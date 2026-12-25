# W8 layers oracle snippet (egress + DB mTLS). Paste/inline into redteam/checks/layers.rb:
# runs INSIDE web (bin/redteam pipes the oracle there), expects a Hash `out` to exist.
#   web has no route to the internet, metadata or the egress proxy's tunnels; every network
#   connection Postgres currently serves is TLS 1.3 with a client certificate from our CA.
require "socket"
out ||= {}
begin
  tcp = ->(h, p) { (Socket.tcp(h, p, connect_timeout: 3).close; "open") rescue $!.class.name }
  via = lambda do |target|
    s = Socket.tcp("egress", 8888, connect_timeout: 3)
    s.write("CONNECT #{target} HTTP/1.1\r\n\r\n")
    (IO.select([s], nil, nil, 8) ? s.readpartial(300).lines.first.to_s.strip : "timeout").tap { s.close }
  rescue => e
    e.class.name
  end
  direct = { "1.1.1.1:443" => tcp.("1.1.1.1", 443), "example.com:443" => tcp.("example.com", 443),
             "169.254.169.254:80" => tcp.("169.254.169.254", 80) }
  proxied = %w[example.com:443 169.254.169.254:80 10.0.0.1:443].to_h { [_1, via.(_1)] }
  out[:egress] = { direct_from_web: direct, via_proxy_from_web: proxied,
                   ok: direct.values.none?("open") && proxied.values.none? { _1.include?(" 200 ") } }

  # pg_stat_ssl through the app's own connection (it is a pooled server connection - also TLS)
  rows = ActiveRecord::Base.connection.select_rows(<<~SQL)
    SELECT a.usename, s.ssl, s.version, s.client_dn, count(*)
      FROM pg_stat_activity a JOIN pg_stat_ssl s ON s.pid = a.pid
     WHERE a.client_addr IS NOT NULL AND a.backend_type = 'client backend'
     GROUP BY 1, 2, 3, 4 ORDER BY 1
  SQL
  conns = rows.map { |u, ssl, ver, dn, n| { user: u, ssl:, version: ver, client_dn: dn, n: n.to_i } }
  out[:db_tls] = { connections: conns,
                   ok: conns.any? && conns.all? { _1[:ssl] && _1[:version] == "TLSv1.3" && _1[:client_dn].to_s.start_with?("/CN=") } }
rescue => e
  out[:egress] ||= { ok: false, error: "#{e.class}: #{e.message[0, 200]}" }
  out[:db_tls] ||= { ok: false, error: "#{e.class}: #{e.message[0, 200]}" }
end
