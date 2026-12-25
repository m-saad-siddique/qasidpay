# QasidPay egress proxy (W8 layers): the ONLY way out of the Docker "internal" network.
#
# Model: Stripe's smokescreen (https://github.com/stripe/smokescreen) - an HTTP CONNECT
# proxy that the app must use for every request to a customer-chosen URL (merchant
# webhooks). The app's own SSRF guard (app/services/safe_http.rb) still runs first; this
# proxy is the enforcement point a compromised app process cannot skip, because the app
# containers have no route to the internet at all (compose networks: internal: true).
#
# Rules, in order (first match wins, one JSON log line per decision, never bodies):
#   1. only CONNECT (TLS tunnels). Plain-HTTP proxying (GET http://...) -> 403
#   2. only ports in EGRESS_PORTS (default 443,8443)                       -> 403
#   3. EGRESS_DENY host suffixes                                           -> 403
#   4. EGRESS_ALLOW host suffixes (empty = any public host: merchants choose their
#      own webhook hosts; a payments company with fixed partners would list them)
#   5. resolve the name HERE; if ANY answer is private / loopback / link-local / cloud
#      metadata / CGNAT / reserved / IPv4-embedding IPv6 -> 403 (same list as SafeHttp)
#   6. only clients in EGRESS_CLIENTS (compose service names, re-resolved every 15 s)
#      may open a tunnel (role = network identity; smokescreen uses mTLS client certs)
#   7. connect to the exact IP that was vetted (no second DNS lookup = no rebinding)
# Limits: 64 concurrent tunnels, 5 s to send the request head, 3 s connect, 30 s idle,
# 120 s per tunnel, 2 MiB per direction.
#
# Runs from the existing qasidpay-app image with plain Ruby (stdlib only, no Rails, no
# secrets):  ruby /egress/proxy.rb   (compose service "egress")
require "socket"
require "ipaddr"
require "json"
require "time"

module EgressProxy
  BLOCKED = %w[
    0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
    192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24
    224.0.0.0/4 240.0.0.0/4 255.255.255.255/32
    ::/128 ::1/128 ::ffff:0:0/96 ::/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/32 2001:2::/48
    2001:10::/28 2001:20::/28 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8
  ].map { IPAddr.new(_1) }.freeze

  Decision = Struct.new(:allow, :status, :reason, :host, :port, :ip, keyword_init: true)

  # Pure policy: (request line, client ip) -> Decision. No I/O except DNS via `resolver`.
  class Policy
    attr_reader :ports, :allow, :deny

    def initialize(ports: [443, 8443], allow: [], deny: [], clients: nil, resolver: nil)
      @ports = ports
      @allow = allow.map(&:downcase)
      @deny = deny.map(&:downcase)
      @clients = clients            # -> callable returning a Set/Array of allowed client IPs, nil = anyone
      @resolver = resolver || ->(h) { Addrinfo.getaddrinfo(h, nil, nil, :STREAM).map(&:ip_address).uniq }
    end

    def self.blocked_ip?(ip)
      addr = IPAddr.new(ip.to_s.sub(/%.*\z/, ""))
      BLOCKED.any? { |net| net.family == addr.family && net.include?(addr) }
    rescue IPAddr::InvalidAddressError
      true
    end

    def self.suffix?(host, list) = list.any? { |s| host == s || host.end_with?(".#{s}") }

    def decide(request_line, client_ip)
      verb, target, = request_line.to_s.split(" ", 3)
      return refuse(405, "only CONNECT tunnels are allowed (plain HTTP egress is refused)", target) unless verb == "CONNECT"
      host, port = parse_target(target)
      return refuse(400, "bad CONNECT target", target) unless host && port
      return refuse(403, "port #{port} not allowed", host, port) unless @ports.include?(port)
      return refuse(403, "host is on the deny list", host, port) if Policy.suffix?(host, @deny)
      return refuse(403, "host is not on the allow list", host, port) if @allow.any? && !Policy.suffix?(host, @allow)
      ips = begin
        @resolver.call(host)
      rescue SocketError, StandardError
        []
      end
      return refuse(502, "cannot resolve", host, port) if ips.empty?
      if (bad = ips.find { Policy.blocked_ip?(_1) })
        return refuse(403, "destination resolves to a private or reserved address (#{bad})", host, port, bad)
      end
      if @clients && !@clients.call.include?(client_ip)
        return refuse(403, "client #{client_ip} may not use egress", host, port, ips.first)
      end
      Decision.new(allow: true, status: 200, reason: "allowed", host:, port:, ip: ips.first)
    end

    private

    def refuse(status, reason, host = nil, port = nil, ip = nil) = Decision.new(allow: false, status:, reason:, host:, port:, ip:)

    def parse_target(t)
      return nil unless t.is_a?(String)
      if (m = t.match(/\A\[([0-9a-fA-F:.]+)\]:(\d{1,5})\z/)) || (m = t.match(/\A([A-Za-z0-9.\-]{1,253}):(\d{1,5})\z/))
        [m[1].downcase.delete_suffix("."), m[2].to_i]
      end
    end
  end

  # Resolves compose service names to their current container IPs (cached 15 s).
  class ClientSet
    def initialize(names) = (@names = names; @at = 0; @ips = []; @mu = Mutex.new)

    def call
      @mu.synchronize do
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) - @at > 15
          @ips = @names.flat_map { |n| Addrinfo.getaddrinfo(n, nil, nil, :STREAM).map(&:ip_address) rescue [] }.uniq
          @at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        end
        @ips
      end
    end
  end

  class Server
    MAX_TUNNELS = Integer(ENV.fetch("EGRESS_MAX_TUNNELS", "64"))
    HEAD_TIMEOUT = 5
    CONNECT_TIMEOUT = 3
    IDLE_TIMEOUT = 30
    MAX_TUNNEL_S = 120
    MAX_BYTES = 2 * 1024 * 1024

    def initialize(policy, port: 8888, log: $stdout)
      @policy, @port, @log = policy, port, log
      @slots = Queue.new
      MAX_TUNNELS.times { @slots << true }
    end

    def run
      server = TCPServer.new("0.0.0.0", @port)
      log(event: "egress.listening", port: @port, ports: @policy.ports, allow: @policy.allow, deny: @policy.deny)
      loop do
        sock = server.accept
        Thread.new(sock) { |s| handle(s) }
      end
    end

    def log(**h) = @log.puts(JSON.generate({ at: Time.now.utc.iso8601(3), **h }))

    def handle(client)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      peer = client.remote_address.ip_address
      slot = @slots.pop(true) rescue nil
      unless slot
        client.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
        return log(event: "egress.denied", client: peer, status: 503, reason: "too many tunnels")
      end
      line = read_head(client)
      if peer == "127.0.0.1" && line.to_s.start_with?("GET /healthz ")   # container healthcheck, not logged
        return client.write("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
      end
      d = line ? @policy.decide(line, peer) : Decision.new(allow: false, status: 408, reason: "request head timeout")
      unless d.allow
        client.write("HTTP/1.1 #{d.status} Egress Denied\r\nContent-Type: text/plain\r\nX-Egress-Reason: #{d.reason.gsub(/[^ -~]/, '')}\r\nConnection: close\r\n\r\negress denied: #{d.reason}\n")
        return log(event: "egress.denied", client: peer, host: d.host, port: d.port, ip: d.ip, status: d.status, reason: d.reason)
      end
      upstream = begin
        Socket.tcp(d.ip, d.port, connect_timeout: CONNECT_TIMEOUT)
      rescue SystemCallError, IOError, SocketError => e
        client.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
        return log(event: "egress.error", client: peer, host: d.host, port: d.port, ip: d.ip, status: 502, reason: e.class.name)
      end
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      up, down = pipe(client, upstream)
      log(event: "egress.tunnel", client: peer, host: d.host, port: d.port, ip: d.ip, status: 200, bytes_up: up, bytes_down: down,
          ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round)
    rescue StandardError => e
      log(event: "egress.error", client: peer, reason: e.class.name)
    ensure
      upstream&.close rescue nil
      client.close rescue nil
      @slots << true if slot
    end

    # Request line + headers (discarded), max 8 KiB, within HEAD_TIMEOUT.
    def read_head(sock)
      buf = +""
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + HEAD_TIMEOUT
      until buf.include?("\r\n\r\n")
        left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return nil if left <= 0 || buf.bytesize > 8192
        return nil unless IO.select([sock], nil, nil, left)
        chunk = sock.read_nonblock(4096, exception: false)
        return nil if chunk.nil?
        buf << chunk unless chunk == :wait_readable
      end
      buf.split("\r\n", 2).first
    end

    def pipe(a, b)
      counts = { a => 0, b => 0 }
      ends = Process.clock_gettime(Process::CLOCK_MONOTONIC) + MAX_TUNNEL_S
      loop do
        ready, = IO.select([a, b], nil, nil, IDLE_TIMEOUT)
        break unless ready
        break if Process.clock_gettime(Process::CLOCK_MONOTONIC) > ends
        done = ready.any? do |src|
          data = src.read_nonblock(16_384, exception: false)
          next false if data == :wait_readable
          next true if data.nil?
          counts[src] += data.bytesize
          next true if counts[src] > MAX_BYTES
          (src == a ? b : a).write(data)
          false
        end
        break if done
      end
      [counts[a], counts[b]]
    rescue IOError, SystemCallError
      [counts[a], counts[b]]
    end
  end

  def self.from_env
    list = ->(k, d = "") { ENV.fetch(k, d).split(",").map(&:strip).reject(&:empty?) }
    clients = list.("EGRESS_CLIENTS")
    Policy.new(ports: list.("EGRESS_PORTS", "443,8443").map { Integer(_1) },
               allow: list.("EGRESS_ALLOW"), deny: list.("EGRESS_DENY"),
               clients: clients.empty? ? nil : ClientSet.new(clients))
  end
end

if $PROGRAM_NAME == __FILE__
  $stdout.sync = true
  Signal.trap("TERM") { exit }
  EgressProxy::Server.new(EgressProxy.from_env, port: Integer(ENV.fetch("EGRESS_PORT", "8888"))).run
end
