# Authenticated (admin JWT) JSON-RPC call to one validator. Ops-only: needs the chain_admin volume.
#   ruby admin_rpc.rb <node 1-4> <method> [json-params]     (run by redteam/chain/admin-rpc.sh)
require "net/http"
require "json"
n, method, params = ARGV[0], ARGV[1], JSON.parse(ARGV[2] || "[]")
url = URI("http://10.78.0.1#{n}:8545")
pw = File.read("/a/rpc-admin.password").strip
http = Net::HTTP.new(url.host, url.port)
login = http.post("/login", JSON.generate(username: "admin", password: pw), "Content-Type" => "application/json")
token = JSON.parse(login.body)["token"] or abort("login failed: #{login.code} #{login.body[0, 120]}")
res = http.post("/", JSON.generate(jsonrpc: "2.0", id: 1, method:, params:), "Content-Type" => "application/json", "Authorization" => "Bearer #{token}")
puts res.body
