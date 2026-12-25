# W8 appsec (rl-03, docs/upgrade/W8-parts/appsec.md): WHO may tell us the client's IP.
#
# Rack (Rack::Attack's req.ip) and Rails (request.remote_ip: sessions, audit, BotGuard) trust
# X-Forwarded-For from EVERY private address by default (10/8, 172.16/12, 192.168/16 ...).
# Inside Docker every container has a private address, so anything on the internal network
# that can reach web:3000 directly could send "X-Forwarded-For: <random>" and get a fresh
# per-IP budget on every request: the red-team box sent 26 sign-in attempts with 26 spoofed
# IPs and none was throttled (limit 20/min). Through the edge it did not work (Caddy replaces
# the header), so the hole was the network position, not the internet.
#
# Rails' RemoteIp picks the first non-proxy address of X-Forwarded-For WITHOUT checking that the
# peer who sent the header is a proxy, so trusting less is not enough: W8::StripUntrustedForwarded
# (the outermost middleware) deletes every forwarding header (X-Forwarded-*, Forwarded, Client-IP,
# X-Real-IP, True-Client-IP) unless the TCP peer is a trusted proxy.
# Only the reverse proxy itself is trusted: the addresses that TRUSTED_PROXY_HOSTS
# (default "caddy") resolves to, re-resolved every 30 s (a recreated Caddy gets a new IP),
# plus loopback. Everyone else's X-Forwarded-For / X-Real-IP / True-Client-IP is ignored and
# the TCP peer address is the client IP.
require "ipaddr"
require "socket"

module W8
  class TrustedProxies
    TTL = 30
    LOOPBACK = [IPAddr.new("127.0.0.0/8"), IPAddr.new("::1/128")].freeze

    def initialize(hosts)
      @hosts = hosts
      @ips = []
      @at = nil
      @mu = Mutex.new
    end

    def ips
      @mu.synchronize do
        if @at.nil? || Process.clock_gettime(Process::CLOCK_MONOTONIC) - @at > TTL
          fresh = @hosts.flat_map { |h| Addrinfo.getaddrinfo(h, nil, nil, :STREAM).map(&:ip_address) rescue [] }.uniq
          @ips = fresh unless fresh.empty?   # a DNS hiccup keeps the last known answer
          @at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        end
        @ips
      end
    end

    # ActionDispatch::RemoteIp calls proxy === ip; Rack's ip_filter gets a String
    def ===(ip)
      addr = IPAddr.new(ip.to_s.sub(/%.*\z/, ""))
      LOOPBACK.any? { _1.include?(addr) } || ips.any? { IPAddr.new(_1) == addr rescue false }
    rescue IPAddr::Error, ArgumentError
      false
    end
    alias include? ===
    alias match? ===
  end
end

W8::TRUSTED_PROXIES = W8::TrustedProxies.new(ENV.fetch("TRUSTED_PROXY_HOSTS", "caddy").split(",").map(&:strip).reject(&:empty?))
Rails.application.config.action_dispatch.trusted_proxies = [W8::TRUSTED_PROXIES]
Rack::Request.ip_filter = ->(ip) { W8::TRUSTED_PROXIES === ip }

module W8
  class StripUntrustedForwarded
    HEADERS = %w[HTTP_X_FORWARDED_FOR HTTP_X_FORWARDED_HOST HTTP_X_FORWARDED_PROTO HTTP_X_FORWARDED_PORT HTTP_X_FORWARDED_SCHEME
                 HTTP_X_FORWARDED_SSL HTTP_FORWARDED HTTP_CLIENT_IP HTTP_X_REAL_IP HTTP_TRUE_CLIENT_IP HTTP_X_CLUSTER_CLIENT_IP].freeze

    def initialize(app, proxies = W8::TRUSTED_PROXIES)
      @app = app
      @proxies = proxies
    end

    def call(env)
      HEADERS.each { env.delete(_1) } unless @proxies === env["REMOTE_ADDR"].to_s.split(",").last.to_s.strip
      @app.call(env)
    end
  end
end
Rails.application.config.middleware.insert_before 0, W8::StripUntrustedForwarded
