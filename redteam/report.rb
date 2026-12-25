# W8: builds the red-team scoreboard from every suite's evidence.
#   bin/redteam report
# Reads docs/evidence/W8-redteam-<suite>.json (+ -invariants.json, -oracle.json, -load.json),
# writes docs/evidence/W8-redteam-summary.json and rewrites the block between
# <!-- scoreboard:start --> and <!-- scoreboard:end --> in docs/upgrade/W8-redteam.md.
require "json"
require "time"

ev = ENV.fetch("RT_OUT", "/docs/evidence")
doc_path = File.join(ENV.fetch("RT_DOCS", "/docs/upgrade"), "W8-redteam.md")
side = /-(invariants|oracle|load|summary)\.json\z/

docs = {}
Dir[File.join(ev, "W8-redteam-*.json")].reject { |f| f.match?(side) }.sort.each do |f|
  d = (JSON.parse(File.read(f)) rescue nil)
  next unless d.is_a?(Hash) && d["suite"] && d["results"]
  d["_file"] = File.basename(f, ".json")
  # one row per suite: if two files claim the same suite name (e.g. a saved baseline), the newest run wins
  docs[d["suite"]] = d if docs[d["suite"]].nil? || d["finished_at"].to_s > docs[d["suite"]]["finished_at"].to_s
end
suites = docs.values.sort_by { _1["suite"] }.map do |d|
  next unless d.is_a?(Hash) && d["suite"] && d["results"]   # side files of a suite (corpus, baseline...) are not suites
  name = d["suite"]
  inv = (JSON.parse(File.read(File.join(ev, "W8-redteam-#{name}-invariants.json"))) rescue nil)
  load = (JSON.parse(File.read(File.join(ev, "W8-redteam-#{name}-load.json"))) rescue nil)
  oracle = (JSON.parse(File.read(File.join(ev, "W8-redteam-#{name}-oracle.json"))) rescue nil)
  c = d["counts"] || {}
  { suite: name, finished_at: d["finished_at"], pass: c["PASS"].to_i, fail: c["FAIL"].to_i, error: c["ERROR"].to_i,
    skip: c["SKIP"].to_i, total: d["results"].size, invariants_ok: inv && inv["ok"], oracle_ok: oracle&.fetch("ok", nil),
    file: d["_file"], load: load, failing: d["results"].select { |r| %w[FAIL ERROR].include?(r["result"]) }.map { |r| r["id"] } }
end.compact
# a suite is counted ONCE: if two evidence files carry the same "suite" (a copied baseline), the latest run wins
suites = suites.group_by { _1[:suite] }.map { |_, v| v.max_by { _1[:finished_at].to_s } }

total = suites.sum { |s| s[:total] }
summary = { generated_at: Time.now.utc.iso8601, suites:, totals: {
  attacks: total, pass: suites.sum { |s| s[:pass] }, fail: suites.sum { |s| s[:fail] },
  error: suites.sum { |s| s[:error] }, skip: suites.sum { |s| s[:skip] },
  invariants_all_ok: suites.reject { |s| s[:invariants_ok].nil? }.all? { |s| s[:invariants_ok] } } }   # nil = evidence with no invariants run (layers-egress-try)
File.write(File.join(ev, "W8-redteam-summary.json"), JSON.pretty_generate(summary))

yn = ->(v) { v.nil? ? "–" : (v ? "✅" : "❌") }
table = +"| Suite | Attacks | PASS | FAIL | ERROR | SKIP | Ledger invariants after | Oracle | Host load (before → after) | Last run |\n"
table << "|---|---|---|---|---|---|---|---|---|---|\n"
suites.each do |s|
  l = s[:load] ? "#{s[:load]['before'].to_s.split.first} → #{s[:load]['after'].to_s.split.first}" : "–"
  table << "| `#{s[:suite]}` | #{s[:total]} | #{s[:pass]} | #{s[:fail]} | #{s[:error]} | #{s[:skip]} | #{yn[s[:invariants_ok]]} | #{yn[s[:oracle_ok]]} | #{l} | #{s[:finished_at]} |\n"
end
t = summary[:totals]
table << "| **all** | **#{t[:attacks]}** | **#{t[:pass]}** | **#{t[:fail]}** | **#{t[:error]}** | **#{t[:skip]}** | #{yn[t[:invariants_all_ok]]} | | | |\n"
open_items = suites.flat_map { |s| s[:failing].map { |id| "`#{s[:suite]}/#{id}`" } }
table << "\nOpen FAIL/ERROR: #{open_items.empty? ? 'none' : open_items.join(', ')}\n"

# Every attack: id, technique, expected defence, result, fix, evidence file.
cell = ->(t) { t.to_s.gsub("|", "\\|").gsub(/\s+/, " ").strip }
attacks = +""
docs.values.sort_by { _1["suite"] }.each do |d|
  attacks << "\n### Suite `#{d['suite']}` (#{d['results'].size} attacks, evidence `docs/evidence/#{d['_file']}.{json,txt}`)\n\n"
  attacks << "| Id | Category | Technique | Expected defence | Result | Fix (if it was a FAIL) |\n|---|---|---|---|---|---|\n"
  d["results"].each do |r|
    res = r["result"] == "SKIP" && r.dig("evidence", "why") ? "SKIP: #{r['evidence']['why'][0, 160]}" : r["result"]
    attacks << "| #{cell[r['id']]} | #{cell[r['category']]} | #{cell[r['technique']]} | #{cell[r['expected']]} | #{cell[res]} | #{cell[r['fix']]} |\n"
  end
end

if File.exist?(doc_path)
  md = File.read(doc_path)
  md = md.sub(/<!-- scoreboard:start -->.*<!-- scoreboard:end -->/m, "<!-- scoreboard:start -->\n#{table}<!-- scoreboard:end -->") if md.include?("<!-- scoreboard:start -->")
  md = md.sub(/<!-- attacks:start -->.*<!-- attacks:end -->/m, "<!-- attacks:start -->\n#{attacks}<!-- attacks:end -->") if md.include?("<!-- attacks:start -->")
  File.write(doc_path, md)
end
puts table
