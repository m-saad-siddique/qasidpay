require "test_helper"
require "socket"

class SafeHttpTest < ActiveSupport::TestCase
  def with_dns(map)
    SafeHttp.resolver = ->(host) { Array(map.fetch(host) { raise SocketError, "nxdomain" }) }
    yield
  ensure
    SafeHttp.resolver = nil
  end

  def refused(url, mode: "live")
    assert_raises(SafeHttp::Blocked, url) { SafeHttp.vet!(url, mode:) }
  end

  test "live mode: only https, only public addresses" do
    with_dns("shop.example" => "93.184.216.34") do
      assert_equal "93.184.216.34", SafeHttp.vet!("https://shop.example/hook", mode: "live").ip
      refused "http://shop.example/hook"                       # plain http in live
      refused "https://user:pw@shop.example/hook"              # credentials in URL
      refused "https://shop.example:22/hook"                   # odd port
      refused "ftp://shop.example/x"
    end
  end

  test "private, loopback, link-local, metadata, CGNAT and reserved ranges are refused (IPv4 + IPv6)" do
    bad = { "a.test" => "127.0.0.1", "b.test" => "10.1.2.3", "c.test" => "172.16.5.4", "d.test" => "192.168.1.1",
            "e.test" => "169.254.169.254", "f.test" => "100.64.0.1", "g.test" => "0.0.0.0", "h.test" => "::1",
            "i.test" => "fe80::1", "j.test" => "fd00:ec2::254", "k.test" => "::ffff:127.0.0.1", "l.test" => "64:ff9b::a9fe:a9fe",
            "m.test" => "2002:7f00:1::", "n.test" => "224.0.0.1", "o.test" => "198.18.0.1" }
    with_dns(bad) { bad.each_key { |h| refused "https://#{h}/hook" } }
  end

  test "a hostname with ANY private answer is refused (mixed A records)" do
    with_dns("mixed.test" => ["93.184.216.34", "10.0.0.5"]) { refused "https://mixed.test/" }
  end

  test "IP literals and odd encodings are judged by the address they resolve to" do
    refused "https://127.0.0.1/"
    refused "https://[::1]/"
    refused "https://2130706433/"           # 127.0.0.1 as a decimal integer
    refused "https://0x7f.1/"
  end

  test "the sandbox bank hook is allowed only for TEST-mode endpoints, by exact host:port" do
    with_dns("banksim" => "172.21.0.9") do
      ENV["WEBHOOK_TEST_ALLOWLIST"] = "banksim:4000"
      assert SafeHttp.vet!("http://banksim:4000/hooks/x", mode: "test")
      refused "http://banksim:4000/hooks/x", mode: "live"
      refused "http://banksim:4001/hooks/x", mode: "test"
    ensure
      ENV.delete("WEBHOOK_TEST_ALLOWLIST")
    end
  end

  test "DNS rebinding: the connection goes to the IP that was vetted, not a second lookup" do
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    got = Thread.new { c = server.accept; req = c.readpartial(4096); c.write("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"); c.close; req }
    calls = 0
    # first answer (the one we vet) = loopback test server, allowed via the test allowlist;
    # any later lookup would say 10.9.9.9 - it must never be used
    SafeHttp.resolver = ->(_h) { (calls += 1) == 1 ? ["127.0.0.1"] : ["10.9.9.9"] }
    ENV["WEBHOOK_TEST_ALLOWLIST"] = "rebind.test:#{port}"
    assert_equal 204, SafeHttp.post("http://rebind.test:#{port}/hook", "{}", { "Content-Type" => "application/json" }, mode: "test")
    assert_equal 1, calls
    assert_match(/Host: rebind.test/, got.value)
  ensure
    SafeHttp.resolver = nil
    ENV.delete("WEBHOOK_TEST_ALLOWLIST")
    server&.close
  end

  test "rebinding to a private IP between create and delivery is caught at delivery" do
    m = merchant
    ep = with_dns("hooks.shop.test" => "93.184.216.34") { m.webhook_endpoints.create!(mode: "live", url: "https://hooks.shop.test/x") }
    ev = Event.create!(event_type: "payment.succeeded", mode: "live", merchant: m, payload: { type: "x", data: {} }, created_at: Time.current)
    d = WebhookDelivery.create!(event: ev, webhook_endpoint: ep, next_attempt_at: Time.current)
    with_dns("hooks.shop.test" => "169.254.169.254") { WebhookDeliveryJob.perform_now(d.id) }
    assert_equal "failed", d.reload.status
    assert_match(/blocked/, d.last_error)
    refute ep.reload.enabled
    assert_match(/ssrf_guard/, ep.disabled_reason)
  end

  test "endpoints with unsafe URLs are refused at creation" do
    m = merchant
    with_dns("internal.test" => "10.0.0.1") do
      ep = m.webhook_endpoints.create(mode: "live", url: "https://internal.test/hook")
      refute ep.persisted?
      assert_match(/private or reserved/, ep.errors[:url].join)
    end
  end
end
