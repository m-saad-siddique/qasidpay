# W6: statement export memory + time, measured in-process through the full Rack stack
# (same middleware as production: session, CSRF, Rack::Attack, CSP). Signs in as the
# sandbox fixture user (script/perf/statement_fixture.rb), switches to Sandbox, downloads
# the CSV and this month's PDF, and drains the body like a socket would.
# Reports wall time, bytes, and the process's peak RSS growth (VmHWM after - RSS before;
# VmHWM is reset via /proc/self/clear_refs first).
#   docker compose exec -T web sh -c 'cat > /tmp/b.rb && bin/rails runner /tmp/b.rb' < script/perf/statement_export_bench.rb
require "rack/mock"
EMAIL = ENV.fetch("EMAIL", "statement-bench@qasidpay.test")
app = Rails.application
jar = {}
call = lambda do |method, path, params: nil|
  env = Rack::MockRequest.env_for("https://localhost#{path}", method:, params:, "HTTP_COOKIE" => jar.map { "#{_1}=#{_2}" }.join("; "),
                                  "REMOTE_ADDR" => "10.9.9.#{rand(2..250)}", "HTTP_USER_AGENT" => "w6-statement-bench", "HTTP_HOST" => "localhost", "HTTPS" => "on")
  status, headers, body = app.call(env)
  Array(headers["set-cookie"]).flat_map { _1.split("\n") }.each { |c| k, v = c.split(";").first.split("=", 2); jar[k] = v }
  [status, headers, body]
end
html = ->(body) { s = +""; body.each { s << _1 }; body.close if body.respond_to?(:close); s }
token = ->(page) { page[/name="csrf-token" content="([^"]+)"/, 1] || page[/name="authenticity_token" value="([^"]+)"/, 1] }
_, _, b = call.("GET", "/session/new")
st, = call.("POST", "/session", params: { email_address: EMAIL, password: ENV.fetch("SEED_PASSWORD", "sandbox-pass-2026"), authenticity_token: token.(html.(b)) })
raise "sign-in failed: #{st}" unless st == 302
_, _, b = call.("GET", "/wallet")
st, = call.("PATCH", "/mode", params: { mode: "test", authenticity_token: token.(html.(b)) })
rss = -> { File.read("/proc/self/status")[/VmRSS:\s+(\d+)/, 1].to_i / 1024.0 }
hwm = -> { File.read("/proc/self/status")[/VmHWM:\s+(\d+)/, 1].to_i / 1024.0 }
u = User.find_by!(email_address: EMAIL)
n = u.wallet("test").postings.count
out = { postings: n, label: ENV["LABEL"], at: Time.now.utc.iso8601 }
[["csv", "/statement.csv"], ["pdf", "/statement.pdf?month=#{Date.current.strftime('%Y-%m')}"]].each do |name, path|
  GC.start
  File.write("/proc/self/clear_refs", "5") rescue nil
  before = rss.()
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  first = nil
  status, headers, body = call.("GET", path)
  bytes = 0
  body.each { |chunk| first ||= Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0; bytes += chunk.bytesize }
  body.close if body.respond_to?(:close)
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  out[name] = { status:, content_type: headers["content-type"], bytes:, seconds: t.round(2), first_byte_s: first&.round(3),
                rss_before_mb: before.round(1), peak_rss_growth_mb: (hwm.() - before).round(1) }
end
puts JSON.pretty_generate(out)
