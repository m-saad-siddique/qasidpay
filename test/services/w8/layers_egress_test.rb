require "test_helper"
require Rails.root.join("deploy/egress/proxy.rb").to_s

# W8 layers: the egress proxy (deploy/egress/proxy.rb) and SafeHttp's proxy path.
class LayersEgressTest < ActiveSupport::TestCase
  include Stubbing

  PUBLIC = "93.184.216.34"

  def policy(resolve = { "merchant.example" => [PUBLIC] }, **o)
    EgressProxy::Policy.new(resolver: ->(h) { resolve.fetch(h) { raise SocketError } }, **o)
  end

  test "the proxy blocks exactly the ranges SafeHttp blocks (no drift between the two guards)" do
    assert_equal SafeHttp::BLOCKED.map { [_1.to_s, _1.prefix] }.sort, EgressProxy::BLOCKED.map { [_1.to_s, _1.prefix] }.sort
  end

  test "only CONNECT to 443/8443 of a public address is allowed" do
    p = policy
    assert p.decide("CONNECT merchant.example:443 HTTP/1.1", "172.21.0.9").allow
    assert p.decide("CONNECT merchant.example:8443 HTTP/1.1", "172.21.0.9").allow
    refute p.decide("GET http://merchant.example/ HTTP/1.1", "172.21.0.9").allow, "plain-HTTP proxying refused"
    %w[80 22 5432 8200 6379].each { |port| refute p.decide("CONNECT merchant.example:#{port} HTTP/1.1", "x").allow, port }
    refute p.decide("CONNECT merchant.example HTTP/1.1", "x").allow, "target without a port"
    refute p.decide("CONNECT user@merchant.example:443 HTTP/1.1", "x").allow, "userinfo"
  end

  test "metadata, private, loopback, CGNAT and IPv4-embedding IPv6 destinations are refused after OUR resolution" do
    bad = { "meta.example" => ["169.254.169.254"], "ten.example" => ["10.1.2.3"], "lo.example" => ["127.0.0.1"],
            "docker.example" => ["172.21.0.4"], "cgnat.example" => ["100.64.0.1"], "v6map.example" => ["::ffff:169.254.169.254"],
            "aws6.example" => ["fd00:ec2::254"], "rebind.example" => [PUBLIC, "127.0.0.1"] }
    p = policy(bad)
    bad.each_key do |h|
      d = p.decide("CONNECT #{h}:443 HTTP/1.1", "x")
      refute d.allow, h
      assert_equal 403, d.status
      assert_match(/private or reserved/, d.reason)
    end
    # literal IPs too (the resolver is not consulted for the decision's safety)
    lit = EgressProxy::Policy.new
    %w[169.254.169.254 10.0.0.1 127.0.0.1 [::1] [fd00:ec2::254]].each { |ip| refute lit.decide("CONNECT #{ip}:443 HTTP/1.1", "x").allow, ip }
  end

  test "deny list, allow list and client identity" do
    assert_match(/deny list/, policy(deny: ["example"]).decide("CONNECT merchant.example:443 HTTP/1.1", "x").reason)
    assert_match(/allow list/, policy(allow: ["hooks.partner.pk"]).decide("CONNECT merchant.example:443 HTTP/1.1", "x").reason)
    assert policy(allow: ["example"]).decide("CONNECT merchant.example:443 HTTP/1.1", "x").allow
    p = policy(clients: -> { ["172.21.0.7"] })
    assert p.decide("CONNECT merchant.example:443 HTTP/1.1", "172.21.0.7").allow
    d = p.decide("CONNECT merchant.example:443 HTTP/1.1", "172.21.0.99")
    refute d.allow
    assert_match(/may not use egress/, d.reason)
    # a blocked destination is reported as such even for an unknown client (the destination rule comes first)
    assert_match(/private/, policy({ "m.example" => ["10.0.0.1"] }, clients: -> { [] }).decide("CONNECT m.example:443 HTTP/1.1", "1.2.3.4").reason)
  end

  # A forced-allow policy pointing at a local echo server: proves the tunnel pipes bytes both ways
  # and that a denial answers 4xx and closes, with one JSON log line per decision.
  class FixedPolicy
    def initialize(decision) = @d = decision
    def decide(*) = @d
    def ports = [443]
    def allow = []
    def deny = []
  end

  def start_proxy(decision)
    log = StringIO.new
    port = TCPServer.open("127.0.0.1", 0).then { |s| p = s.addr[1]; s.close; p }
    srv = EgressProxy::Server.new(FixedPolicy.new(decision), port:, log:)
    t = Thread.new { srv.run }
    40.times { break if log.string.include?("listening"); sleep 0.05 }
    [port, log, t]
  end

  test "tunnel: 200 then bytes both ways; denial: 403 and close" do
    echo = TCPServer.new("127.0.0.1", 0)
    et = Thread.new { c = echo.accept; c.write(c.readpartial(100).upcase); c.close }
    d = EgressProxy::Decision.new(allow: true, status: 200, reason: "allowed", host: "merchant.example", port: echo.addr[1], ip: "127.0.0.1")
    port, log, t = start_proxy(d)
    s = TCPSocket.new("127.0.0.1", port)
    s.write("CONNECT merchant.example:443 HTTP/1.1\r\nHost: merchant.example:443\r\n\r\n")
    assert_match(/\AHTTP\/1.1 200/, s.readpartial(200))
    s.write("ping")
    assert_equal "PING", s.readpartial(10)
    s.close
    et.join(2)
    t.kill

    port, log, t = start_proxy(EgressProxy::Decision.new(allow: false, status: 403, reason: "destination resolves to a private or reserved address (169.254.169.254)", host: "meta", port: 443))
    s = TCPSocket.new("127.0.0.1", port)
    s.write("CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n")
    resp = s.read
    assert_match(/\AHTTP\/1.1 403/, resp)
    assert_match(/X-Egress-Reason: destination resolves/, resp)
    sleep 0.05
    line = JSON.parse(log.string.lines.last)
    assert_equal "egress.denied", line["event"]
    assert_equal 403, line["status"]
    t.kill
  ensure
    echo&.close
  end

  test "SafeHttp tunnels live webhooks through EGRESS_PROXY with CONNECT host:443 and keeps its own vetting" do
    fake = TCPServer.new("127.0.0.1", 0)
    seen = Queue.new
    ft = Thread.new do
      c = fake.accept
      seen << c.readpartial(500).lines.first.strip
      c.write("HTTP/1.1 403 Egress Denied\r\nConnection: close\r\n\r\n")
      c.close
    end
    SafeHttp.resolver = ->(_) { [PUBLIC] }
    ENV["EGRESS_PROXY"] = "http://127.0.0.1:#{fake.addr[1]}"
    assert_raises(Net::HTTPClientException) { SafeHttp.post("https://merchant.example/hook", "{}", {}, mode: "live") }
    assert_equal "CONNECT merchant.example:443 HTTP/1.1", seen.pop
    # SafeHttp still refuses private targets itself, before any proxy is involved
    SafeHttp.resolver = ->(_) { ["10.0.0.7"] }
    assert_raises(SafeHttp::Blocked) { SafeHttp.post("https://merchant.example/hook", "{}", {}, mode: "live") }
    # plain HTTP never goes out through the proxy
    SafeHttp.resolver = ->(_) { [PUBLIC] }
    e = assert_raises(SafeHttp::Blocked) { SafeHttp.post("http://merchant.example/hook", "{}", {}, mode: "test") }
    assert_match(/plain-HTTP egress/, e.message)
  ensure
    ENV.delete("EGRESS_PROXY")
    SafeHttp.resolver = nil
    ft&.join(2)
    fake&.close
  end

  test "no public DNS inside the app network: with the proxy the name is vetted by the proxy, without it the URL is refused" do
    SafeHttp.resolver = ->(_) { [] }
    assert_raises(SafeHttp::Blocked) { SafeHttp.vet!("https://merchant.example/hook", mode: "live") }
    ENV["EGRESS_PROXY"] = "http://egress:8888"
    t = SafeHttp.vet!("https://merchant.example/hook", mode: "live")
    assert_nil t.ip, "deferred to the egress proxy"
    assert_raises(SafeHttp::Blocked) { SafeHttp.vet!("https://169.254.169.254/x", mode: "live") }   # literal: still checked here
    SafeHttp.resolver = ->(_) { ["172.21.0.4"] }                                                   # Docker-resolvable internal name
    assert_raises(SafeHttp::Blocked) { SafeHttp.vet!("https://db/x", mode: "live") }
  ensure
    ENV.delete("EGRESS_PROXY")
    SafeHttp.resolver = nil
  end

  test "the sandbox bank hook (test allowlist, internal network) stays direct" do
    stub_singleton(SafeHttp, :test_allowlist, -> { ["banksim:4000"] }) do
      assert SafeHttp.direct?(URI("http://banksim:4000/hooks"), "test")
      refute SafeHttp.direct?(URI("http://banksim:4000/hooks"), "live")
      refute SafeHttp.direct?(URI("https://merchant.example/hook"), "test")
    end
  end
end
