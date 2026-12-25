require "resolv"
require "ipaddr"
require "net/http"

# Outbound HTTP to URLs that CUSTOMERS chose (merchant webhook endpoints).
# Server-side request forgery guard (OWASP ASVS 5.0 V1.3 / OWASP SSRF cheat sheet):
#   1. only http(s), no userinfo, only ports 443/8443 (+80/8080 in test mode)
#   2. live mode: https only
#   3. resolve DNS ourselves; refuse if ANY answer is private, loopback, link-local,
#      cloud metadata (169.254.169.254, fd00:ec2::254), CGNAT, multicast, reserved,
#      or an IPv6 form that embeds IPv4 (mapped, NAT64, 6to4, Teredo)
#   4. connect to the exact IP we vetted (Net::HTTP#ipaddr) - a DNS-rebinding
#      server that answers "public" to us and "127.0.0.1" a moment later gains nothing;
#      TLS still verifies the certificate against the hostname (SNI + verify_hostname)
#   5. no redirects followed, short timeouts, response body capped
# The sandbox bank's /hooks target is allowed ONLY for test-mode endpoints, by exact host:port.
module SafeHttp
  class Blocked < StandardError; end

  BLOCKED = %w[
    0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
    192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24
    224.0.0.0/4 240.0.0.0/4 255.255.255.255/32
    ::/128 ::1/128 ::ffff:0:0/96 ::/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/32 2001:2::/48
    2001:10::/28 2001:20::/28 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8
  ].map { IPAddr.new(_1) }.freeze
  HOSTNAME = /\A(?=.{1,253}\z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/
  LOCAL_SUFFIXES = %w[.localhost .local .internal .localdomain .home.arpa .lan .intranet .corp].freeze
  # Public wildcard-DNS services that answer with the IP written in the name (127.0.0.1.nip.io,
  # 10-0-0-1.sslip.io) or always with loopback (localtest.me, lvh.me): the classic SSRF/rebinding
  # helpers. The egress proxy would refuse them at connect time anyway (it resolves + vets); this
  # refuses them at registration so a merchant never stores one.
  LOOPBACK_DNS = %w[localtest.me lvh.me vcap.me lacolhost.com fuf.me yoogle.com nip.io sslip.io xip.io traefik.me localh.st].freeze
  EMBEDDED_IPV4 = /(?:\A|[.-])((?:\d{1,3}[.-]){3}\d{1,3})(?:[.-]|\z)/
  LIVE_PORTS = [443, 8443].freeze
  TEST_PORTS = [80, 443, 8080, 8443].freeze
  MAX_BODY = 16 * 1024

  Target = Data.define(:uri, :ip)

  class << self
    attr_writer :resolver   # tests inject a fake DNS

    def resolver = @resolver || ->(host) { Addrinfo.getaddrinfo(host, nil, nil, :STREAM).map(&:ip_address).uniq }
    def test_allowlist = ENV.fetch("WEBHOOK_TEST_ALLOWLIST", "").split(",").map { _1.strip.downcase }.reject(&:empty?)
  end

  module_function

  # -> Target(uri, ip) or raise Blocked
  def vet!(url, mode:)
    uri = URI.parse(url.to_s.strip)
    raise Blocked, "URL must be http(s)" unless uri.is_a?(URI::HTTP) && uri.hostname.present?
    raise Blocked, "credentials in the URL are not allowed" if uri.userinfo
    # W8 appsec (sf-01): "localhost." (trailing dot = the same name, fully qualified) and names the
    # app cannot resolve used to pass straight to the egress proxy. Normalise, then refuse what
    # can only mean "inside": non-hostname characters (%-encoded / unicode hosts), single-label
    # names (Docker service names like db, vault), and the local-only suffixes.
    host = uri.hostname.downcase.sub(/\.+\z/, "")
    ip_literal = (IPAddr.new(host) rescue nil)
    if mode == "test" && test_allowlist.include?("#{host}:#{uri.port}")
      return Target.new(uri:, ip: resolve(host).first || raise(Blocked, "cannot resolve #{host}"))
    end
    raise Blocked, "live endpoints must use https" if mode != "test" && uri.scheme != "https"
    raise Blocked, "port #{uri.port} not allowed" unless (mode == "test" ? TEST_PORTS : LIVE_PORTS).include?(uri.port)
    unless ip_literal
      raise Blocked, "invalid host name" unless host.match?(HOSTNAME)
      raise Blocked, "#{host} is an internal name (private network)" if !host.include?(".") || host.end_with?(*LOCAL_SUFFIXES) || host == "localhost"
      raise Blocked, "#{host} is a loopback DNS alias (private network)" if LOOPBACK_DNS.any? { host == _1 || host.end_with?(".#{_1}") }
      if (m = host.match(EMBEDDED_IPV4)) && blocked_ip?(m[1].tr("-", "."))
        raise Blocked, "#{host} embeds a private address (#{m[1]})"
      end
    end
    ips = resolve(host)
    if ips.empty?
      # W8: app containers have no public DNS (internal network). With the egress proxy the
      # PROXY resolves + vets the name (and connects to the IP it vetted); names Docker DOES
      # resolve (db, vault, ...) still get refused right here.
      raise Blocked, "cannot resolve #{host}" unless egress_proxy && !(IPAddr.new(host) rescue nil)
      return Target.new(uri:, ip: nil)
    end
    if (bad = ips.find { blocked_ip?(_1) })
      raise Blocked, "#{host} resolves to a private or reserved address (#{bad})"
    end
    Target.new(uri:, ip: ips.first)
  rescue URI::InvalidURIError
    raise Blocked, "invalid URL"
  end

  def blocked_ip?(ip)
    addr = IPAddr.new(ip.to_s.sub(/%.*\z/, ""))   # drop an IPv6 zone id
    BLOCKED.any? { |net| net.family == addr.family && net.include?(addr) }
  rescue IPAddr::InvalidAddressError
    true
  end

  def resolve(host)
    SafeHttp.resolver.call(host)
  rescue SocketError, Resolv::ResolvError
    []
  end

  # W8 layers: the app containers have NO route to the internet; the only way out is the
  # egress proxy (deploy/egress/proxy.rb, smokescreen-style CONNECT proxy that re-vets the
  # destination IP itself). EGRESS_PROXY=http://egress:8888 in compose. Only the sandbox
  # bank's test hook (WEBHOOK_TEST_ALLOWLIST, on the internal network) is reached directly.
  def egress_proxy = (v = ENV["EGRESS_PROXY"].to_s.strip).empty? ? nil : URI(v)
  def direct?(uri, mode) = mode == "test" && test_allowlist_hit?(uri)
  def test_allowlist_hit?(uri) = SafeHttp.test_allowlist.include?("#{uri.hostname.downcase}:#{uri.port}")

  # POST and return the HTTP status code. Connects to the pinned, vetted IP (direct), or
  # tunnels through the egress proxy (TLS is still end-to-end: we verify the merchant's cert).
  def post(url, body, headers, mode:)
    t = vet!(url, mode:)
    proxy = egress_proxy unless direct?(t.uri, mode)
    if proxy
      raise Blocked, "plain-HTTP egress is not allowed (use https)" unless t.uri.scheme == "https"
      http = Net::HTTP.new(t.uri.hostname, t.uri.port, proxy.hostname, proxy.port)
    else
      raise Blocked, "cannot resolve #{t.uri.hostname}" unless t.ip
      http = Net::HTTP.new(t.uri.hostname, t.uri.port)
      http.ipaddr = t.ip
    end
    http.use_ssl = t.uri.scheme == "https"
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER if http.use_ssl?
    http.open_timeout = 2
    http.read_timeout = 5
    http.write_timeout = 5
    http.max_retries = 0
    req = Net::HTTP::Post.new(t.uri.request_uri, headers)
    req.body = body
    http.start do |h|
      h.request(req) do |res|
        read = 0
        res.read_body { |chunk| read += chunk.bytesize; break if read > MAX_BODY }
        return res.code.to_i
      end
    end
  end
end
