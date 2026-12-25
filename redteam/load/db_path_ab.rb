# W8 load: where does per-query time go? SELECT 1 + a PK lookup round trip from INSIDE web, interleaved:
#   app path   web -> PgBouncer (TLS, verify-full) -> Postgres (TLS)   = production
#   direct-tls web -> Postgres:5432 TLS                (no PgBouncer)
#   direct     web -> Postgres:5432 sslmode=disable     (no PgBouncer, no TLS)  - measurement only
#   bin/rails runner redteam/load/db_path_ab.rb   (prints one JSON line; no credentials printed)
N = Integer(ENV.fetch("N", "1500"))
base = ActiveRecord::Base.connection_db_config.configuration_hash.dup
mk = ->(name, over) { Class.new(ActiveRecord::Base) { self.abstract_class = true }.tap { |k| Object.const_set(name, k); k.establish_connection(base.merge(over)) } }
paths = { "app_pgbouncer_tls" => ActiveRecord::Base,
          "direct_tls" => mk.("W8AbDirectTls", host: "db", port: 5432, sslmode: base[:sslmode] || "require", prepared_statements: true),
          "direct_plain_refused" => mk.("W8AbDirectPlain", host: "db", port: 5432, sslmode: "disable", prepared_statements: true) }   # expected: refused (no plaintext DB path)
ids = Account.order(:id).limit(1000).pluck(:id)
res = Hash.new { |h, k| h[k] = { s1: [], pk: [] } }
errors = {}
ActiveRecord::Base.uncached do
3.times do
  paths.each do |name, k|
    c = k.connection
    N.times do
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC); c.uncached { c.select_value("SELECT 1") }; res[name][:s1] << Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC); c.uncached { c.select_value("SELECT balance_minor FROM accounts WHERE id = #{ids.sample}") }; res[name][:pk] << Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
    end
  rescue => e
    errors[name] = "#{e.class}: #{e.message[0, 120]}"
  end
end
end
pc = ->(xs, p) { s = xs.sort; s.empty? ? nil : (s[[(p * s.size).ceil - 1, 0].max] * 1000).round(3) }
out = res.transform_values { |v| v.transform_values { |xs| { n: xs.size, p50_ms: pc.(xs, 0.5), p95_ms: pc.(xs, 0.95), avg_ms: xs.empty? ? nil : (xs.sum / xs.size * 1000).round(3) } } }
puts JSON.generate(paths: out, errors:, sslmode_app: base[:sslmode], at: Time.current.iso8601)
