# W8: single-use ids (request-signature nonces when Redis is unavailable, spent proof-of-work
# challenges). The unique (scope, nonce) index makes "first one wins" atomic across every
# Puma worker; expired rows are deleted by FinancialOpsJob "bot_nonce_cleanup".
class BotNonce < ApplicationRecord
  def self.claim(scope, nonce, ttl:)
    res = connection.exec_query(sanitize_sql_array([<<~SQL, scope.to_s[0, 60], nonce.to_s[0, 200], ttl.from_now]))
      INSERT INTO bot_nonces (scope, nonce, expires_at, created_at) VALUES (?, ?, ?, now())
      ON CONFLICT (scope, nonce) DO NOTHING RETURNING id
    SQL
    res.rows.any?
  end

  def self.cleanup!(now: Time.current) = where("expires_at < ?", now).in_batches(of: 5000).delete_all
end
