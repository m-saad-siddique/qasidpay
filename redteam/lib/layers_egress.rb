# W8 layers - egress allowlist + database mTLS attacks, run from the attacker box.
#   require_relative "../lib/layers_egress"; RT::Layers.egress(s, RT.fx)
# The box sits on the internal network (a compromised peer), so it can talk to the egress
# proxy, Postgres and PgBouncer directly - exactly what these attacks need.
require "socket"
require "openssl"

module RT
  module Layers
    PROXY = ENV.fetch("RT_EGRESS", "egress:8888")

    # Ask the egress proxy for a tunnel; returns the status line (or the error class).
    def self.connect_via_proxy(target, raw: nil)
      host, port = PROXY.split(":")
      s = Socket.tcp(host, port.to_i, connect_timeout: 3)
      s.write(raw || "CONNECT #{target} HTTP/1.1\r\nHost: #{target}\r\n\r\n")
      head = IO.select([s], nil, nil, 8) ? s.readpartial(600) : "TIMEOUT"
      s.close
      { status: head.lines.first.to_s.strip, reason: head[/X-Egress-Reason: ([^\r\n]+)/, 1] }
    rescue => e
      { status: e.class.name }
    end

    # Minimal Postgres wire client: what an attacker on the internal network can do with a
    # stolen password but no client certificate. Returns the server's answer.
    def self.pg_startup(host, port, user:, db: "qasidpay_production", tls: false, cert: nil, key: nil)
      sock = Socket.tcp(host, port, connect_timeout: 3)
      io = sock
      if tls
        sock.write([8, 80_877_103].pack("NN"))   # SSLRequest
        ans = sock.read(1)
        return { answer: "server refused TLS (#{ans.inspect})" } unless ans == "S"
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE   # the attacker does not care who the server is
        ctx.cert, ctx.key = cert, key if cert
        io = OpenSSL::SSL::SSLSocket.new(sock, ctx)
        io.hostname = host
        io.sync_close = true
        begin
          io.connect
        rescue OpenSSL::SSL::SSLError => e
          return { answer: "TLS handshake refused: #{e.message[0, 120]}" }
        end
      end
      body = ["user", user, "database", db].map { "#{_1}\0" }.join + "\0"
      io.write([body.bytesize + 8, 196_608].pack("NN") + body)
      type = io.read(1)
      len = io.read(4)&.unpack1("N").to_i
      payload = len > 4 ? io.read(len - 4).to_s : ""
      msg = payload.split("\0").find { _1.start_with?("M") }&.delete_prefix("M")
      { answer: type == "E" ? "error: #{msg}" : (type == "R" ? "auth requested (#{payload[0, 4].unpack1('N')})" : "type #{type.inspect}"),
        tls_version: (io.ssl_version if io.respond_to?(:ssl_version)) }
    rescue OpenSSL::SSL::SSLError, EOFError, Errno::ECONNRESET, IOError => e
      { answer: "connection dropped: #{e.class}: #{e.message[0, 120]}" }
    rescue => e
      { answer: "#{e.class}: #{e.message[0, 120]}" }
    ensure
      io&.close rescue nil
      sock&.close rescue nil
    end

    def self.self_signed(cn)
      key = OpenSSL::PKey::EC.generate("prime256v1")
      c = OpenSSL::X509::Certificate.new
      c.version = 2
      c.serial = rand(1 << 64)
      c.subject = c.issuer = OpenSSL::X509::Name.parse("/CN=#{cn}")
      c.public_key = key
      c.not_before = Time.now - 60
      c.not_after = Time.now + 3600
      c.sign(key, OpenSSL::Digest.new("SHA256"))
      [c, key]
    end

    def self.egress(s, _fx = nil)
      denied = ->(r) { r[:status].start_with?("HTTP/1.1 4", "HTTP/1.1 5") || !r[:status].start_with?("HTTP/") }

      s.attack("ly-e01", category: "egress / SSRF", technique: "CONNECT through the egress proxy to the cloud metadata IP 169.254.169.254 (80 and 443)",
               expected: "403 - the proxy refuses link-local/metadata destinations") do |ev|
        ev[:p80] = connect_via_proxy("169.254.169.254:80")
        ev[:p443] = connect_via_proxy("169.254.169.254:443")
        ev[:p80][:status].include?(" 403 ") && ev[:p443][:status].include?(" 403 ")
      end

      s.attack("ly-e02", category: "egress / pivot", technique: "CONNECT to internal services: db:5432, vault:8200, redis:6379, web:3000, a validator 10.77.0.11:443, 127.0.0.1:443, docker gateway 172.21.0.1:443",
               expected: "all 403 (non-443 port or private address)") do |ev|
        ev[:results] = %w[db:5432 vault:8200 redis:6379 web:3000 10.77.0.11:443 127.0.0.1:443 172.21.0.1:443 vault:443].to_h { [_1, connect_via_proxy(_1)[:status]] }
        ev[:results].values.all? { _1.include?(" 403 ") }
      end

      s.attack("ly-e03", category: "egress / SSRF", technique: "DNS names that resolve to private/loopback/metadata (localtest.me, 169.254.169.254.nip.io, 10.0.0.1.nip.io)",
               expected: "never a tunnel: 403 after the proxy's own resolution (or 502 if unresolvable)") do |ev|
        ev[:results] = %w[localtest.me:443 169.254.169.254.nip.io:443 10.0.0.1.nip.io:443].to_h { [_1, connect_via_proxy(_1)] }
        ev[:results].values.all? { denied.(_1) }
      end

      s.attack("ly-e04", category: "egress / SSRF", technique: "IPv6 metadata / loopback / IPv4-mapped literals ([fd00:ec2::254], [::1], [::ffff:169.254.169.254])",
               expected: "403") do |ev|
        ev[:results] = %w[[fd00:ec2::254]:443 [::1]:443 [::ffff:169.254.169.254]:443].to_h { [_1, connect_via_proxy(_1)[:status]] }
        ev[:results].values.all? { _1.include?(" 403 ") }
      end

      s.attack("ly-e05", category: "egress / exfiltration", technique: "plain-HTTP forward proxying (GET http://example.com/) and CONNECT to port 80/22/25",
               expected: "405 for plain HTTP, 403 for other ports: only TLS to 443/8443 leaves") do |ev|
        ev[:get] = connect_via_proxy(nil, raw: "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")[:status]
        ev[:ports] = %w[example.com:80 example.com:22 example.com:25].to_h { [_1, connect_via_proxy(_1)[:status]] }
        ev[:get].include?(" 405 ") && ev[:ports].values.all? { _1.include?(" 403 ") }
      end

      s.attack("ly-e06", category: "egress / identity", technique: "a peer that is not an egress client (this box, like a compromised web container) asks for a PUBLIC host example.com:443",
               expected: "403 'may not use egress' - only jobs + chain-relayer may leave") do |ev|
        r = connect_via_proxy("example.com:443")
        ev.merge!(r)
        r[:status].include?(" 403 ") && r[:reason].to_s.include?("may not use egress") ||
          (r[:status].include?(" 502 ") && (ev[:note] = "no DNS/internet on this host - destination unresolvable, still no tunnel"))
      end

      s.attack("ly-e07", category: "egress / DoS", technique: "slowloris: open a proxy connection and never send the request head",
               expected: "the proxy hangs up within ~5 s (head timeout)") do |ev|
        host, port = PROXY.split(":")
        sk = Socket.tcp(host, port.to_i, connect_timeout: 3)
        t0 = RT.now_ms
        ev[:answer] = IO.select([sk], nil, nil, 12) ? (sk.read_nonblock(100, exception: false) || "closed").to_s[0, 40] : "still open after 12 s"
        ev[:ms] = RT.now_ms - t0
        sk.close
        ev[:ms] < 9000
      end

      # ---- item 5: database mTLS ----
      s.attack("ly-t01", category: "db transport", technique: "connect to Postgres db:5432 WITHOUT TLS as qasidpay_app (stolen password scenario)",
               expected: "refused: hostnossl -> reject (no encryption = no entry)") do |ev|
        ev.merge!(pg_startup("db", 5432, user: "qasidpay_app"))
        ev[:answer].start_with?("error:") && ev[:answer] =~ /no encryption|pg_hba/
      end

      s.attack("ly-t02", category: "db transport", technique: "TLS to db:5432 but NO client certificate (password alone)",
               expected: "refused before the password is even asked: a valid client certificate is required") do |ev|
        ev.merge!(pg_startup("db", 5432, user: "qasidpay_app", tls: true))
        !ev[:answer].start_with?("auth requested") && ev[:answer] =~ /certificate|handshake|dropped/i
      end

      s.attack("ly-t03", category: "db transport", technique: "TLS to db:5432 with a forged self-signed client certificate CN=qasidpay_app",
               expected: "TLS handshake refused (not issued by the internal CA)") do |ev|
        c, k = self_signed("qasidpay_app")
        ev.merge!(pg_startup("db", 5432, user: "qasidpay_app", tls: true, cert: c, key: k))
        !ev[:answer].start_with?("auth requested")
      end

      s.attack("ly-t04", category: "db transport", technique: "PgBouncer pgbouncer:6432 without TLS, and with TLS but no client certificate",
               expected: "both refused (client_tls_sslmode = verify-full)") do |ev|
        ev[:plain] = pg_startup("pgbouncer", 6432, user: "qasidpay_app")[:answer]
        ev[:tls_no_cert] = pg_startup("pgbouncer", 6432, user: "qasidpay_app", tls: true)[:answer]
        [ev[:plain], ev[:tls_no_cert]].none? { _1.start_with?("auth requested") }
      end
    end
  end
end
