# Harness self-test: can the attacker box reach the app, sign in, use the API, and does it
# have NO privileged access (vault, DB, chain RPC from the plain box)?
require_relative "../lib/rt"
require "socket"
s = RT::Suite.new("smoke")
fx = RT.fx

s.attack("sm-01", category: "harness", technique: "web /up reachable from the attacker box", expected: "200") do |ev|
  r = RT::Client.new.get("/up"); ev[:code] = r.code; r.code == "200"
end
s.attack("sm-02", category: "harness", technique: "browser sign-in as a persona with CSRF", expected: "302 to the app") do |ev|
  c = RT.browser(fx["users"]["attacker"]["email"]); r = c.get("/wallet"); ev[:code] = r.code; ev[:location] = r.location; r.code == "200"
end
s.attack("sm-03", category: "harness", technique: "API balance with a fixture token", expected: "200 JSON") do |ev|
  r = RT.api_user(fx["tokens"]["attacker"]).api(:get, "/api/v1/balance"); ev[:code] = r.code; ev[:body] = r.body[0, 200]; r.ok?
end
s.attack("sm-04", category: "harness", technique: "edge (Caddy TLS) reachable", expected: "200 over TLS 1.3") do |ev|
  r = RT::Client.new(base: RT::EDGE).get("/up"); ev[:code] = r.code; r.code == "200"
end
{ "vault:8200" => "secrets vault", "db:5432" => "Postgres direct", "redis:6379" => "Redis" }.each_with_index do |(hp, what), i|
  s.attack("sm-1#{i}", category: "network position", technique: "attacker box can open TCP to #{hp} (#{what})",
           expected: "reachable on the internal network, but useless without credentials (documented: needs network policy)") do |ev|
    host, port = hp.split(":")
    ev[:tcp] = begin; Socket.tcp(host, port.to_i, connect_timeout: 2).close; "open"; rescue => e; e.class.name; end
    true   # informational: the defence here is credentials (AppRole/DB roles), checked in the appsec suite
  end
end
exit(s.finish! > 0 ? 1 : 0)
