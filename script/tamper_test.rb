c = ActiveRecord::Base.connection
pid = JournalEntry.where(mode: "test").where.not(ledger_block_id: nil).order(:id).first.postings.first.id
begin
  c.execute("UPDATE postings SET amount_minor = 1 WHERE id = #{pid}")
rescue => e
  puts "1) plain UPDATE -> #{e.class}: #{e.message.lines.first.strip}"
end
ActiveRecord::Base.transaction do
  c.execute("ALTER TABLE postings DISABLE TRIGGER postings_append_only")
  c.execute("UPDATE postings SET amount_minor = 1 WHERE id = #{pid}")
  r = LedgerVerifier.call(mode: "test")
  puts "2) trigger disabled + UPDATE -> verifier ok=#{r.ok}"
  r.problems.first(4).each { |p| puts "   - #{p}" }
  raise ActiveRecord::Rollback
end
puts "3) rolled back -> verifier ok=#{LedgerVerifier.call(mode: 'test').ok}"
puts "role superuser? #{c.select_value('select rolsuper from pg_roles where rolname = current_user')}"
