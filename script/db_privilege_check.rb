# Proves the runtime role is least-privilege. Run in the web container (role qasidpay_app):
#   docker compose exec -T web sh -c 'cat > /tmp/p.rb && bin/rails runner /tmp/p.rb' < script/db_privilege_check.rb
c = ActiveRecord::Base.connection
role = c.select_value("SELECT current_user")
attrs = c.select_one("SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user")
puts "connected as: #{role}  #{attrs}"
puts "owner of postings: #{c.select_value("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'postings'")}"
pid = Posting.order(:id).first&.id || 0
attempts = {
  "ALTER TABLE postings DISABLE TRIGGER postings_append_only" => "ALTER TABLE postings DISABLE TRIGGER postings_append_only",
  "ALTER TABLE postings DISABLE TRIGGER ALL" => "ALTER TABLE postings DISABLE TRIGGER ALL",
  "DROP TABLE audit_logs" => "DROP TABLE audit_logs",
  "TRUNCATE postings" => "TRUNCATE postings",
  "UPDATE postings (privilege, before trigger)" => "UPDATE postings SET amount_minor = 1 WHERE id = #{pid}",
  "DELETE FROM audit_logs" => "DELETE FROM audit_logs WHERE id = (SELECT min(id) FROM audit_logs)",
  "UPDATE journal_entries.reference" => "UPDATE journal_entries SET reference = 'x' WHERE id = (SELECT min(id) FROM journal_entries)",
  "CREATE TABLE in public" => "CREATE TABLE evil (id int)",
  "ALTER TABLE accounts DROP CONSTRAINT accounts_no_overdraft" => "ALTER TABLE accounts DROP CONSTRAINT accounts_no_overdraft",
  "SET ROLE qasidpay (superuser)" => "SET ROLE qasidpay",
  "SET session_replication_role = replica (skips triggers)" => "SET session_replication_role = replica",
  "INSERT INTO schema_migrations" => "INSERT INTO schema_migrations VALUES ('99999999999999')",
  "CREATE FUNCTION" => "CREATE FUNCTION f() RETURNS int AS 'select 1' LANGUAGE sql",
  "pg_read_server_files / COPY FROM PROGRAM" => "COPY audit_logs FROM PROGRAM 'id'"
}
refused = 0
attempts.each do |label, sql|
  ActiveRecord::Base.transaction(requires_new: true) do
    c.execute(sql)
    puts "  ALLOWED  #{label}   <-- PROBLEM"
    raise ActiveRecord::Rollback
  end
rescue ActiveRecord::StatementInvalid => e
  refused += 1
  puts "  refused  #{label}: #{e.cause.class.name.split('::').last} - #{e.message.lines.first.sub(/\A.*ERROR:\s*/, '').strip}"
end
puts "#{refused}/#{attempts.size} dangerous statements refused"
ok = ActiveRecord::Base.transaction(requires_new: true) { c.select_value("SELECT count(*) FROM accounts").to_i.positive?.tap { raise ActiveRecord::Rollback } }
puts "normal DML still works (SELECT): #{Account.count.positive?}"
