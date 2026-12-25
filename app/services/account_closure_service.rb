# W6: customer account closure + crypto-shredding of personal data.
#
# close!  (customer, password re-entered)
#   preconditions: every account the user owns has a zero balance (all wallets, all
#   currencies, pots, credit line) - money is never "closed away", the customer withdraws
#   or spends it first; no open card holds; not the owner of a merchant.
#   effects: closed_at, shred date = closed_at + retention, cards closed, mandates revoked,
#   sessions + passkeys + devices removed (open WebSockets dropped). No ledger entry: no
#   money moves. Signing in is refused from now on.
#
# shred_due! (FinancialOpsJob "pii_shred", daily) after the AML record-keeping period
#   (FATF R.11 / AML Act: 5 years after the relationship ends; PII_RETENTION_DAYS):
#   PiiVault.shred! deletes the user's data key -> sealed KYC identity unreadable everywhere,
#   incl. backups; the plain lookup columns (name, email, phone, CNIC, TOTP secret) are
#   overwritten with tombstones; ledger account names are generalised. The ledger itself
#   (entries, postings, hashes, blocks, chain anchors) is untouched and LedgerVerifier stays green.
module AccountClosureService
  Error = Class.new(StandardError)
  RETENTION = (ENV["PII_RETENTION_DAYS"].presence || 1825).to_i.days

  module_function

  def blockers(user)
    out = []
    out << "move or spend your remaining balance first" if Account.where(user_id: user.id).where.not(balance_minor: 0).exists?
    out << "you own a merchant account - close it with support first" if user.merchant
    out << "a card payment is still pending" if CardAuthorization.joins(:card).where(cards: { user_id: user.id }, status: "held").exists?
    out << "already closed" if user.closed_at
    out
  end

  def close!(user, password:)
    raise Error, "password did not match" unless user.authenticate(password)
    User.transaction(requires_new: true) do
      user.lock!("FOR NO KEY UPDATE")
      problems = blockers(user)
      raise Error, problems.to_sentence.upcase_first if problems.any?
      now = Time.current
      user.cards.where.not(status: "closed").update_all(status: "closed", updated_at: now)
      user.mandates.where(status: "active").update_all(status: "revoked", revoked_at: now, updated_at: now)
      user.update_columns(closed_at: now, pii_shred_after: now + RETENTION, updated_at: now)
      AuditLog.record!("account.closed", subject: "user:#{user.id}", user:, shred_after: (now + RETENTION).to_date.iso8601)
    end
    user.sessions.destroy_all          # after commit: each destroy drops that session's sockets
    user.webauthn_credentials.destroy_all
    user.devices.destroy_all
    user.mobile_devices.active.each { _1.revoke!(reason: "account_closed") }   # W12: app installs lose every token
    user
  end

  def shred_due!(now: Time.current, limit: 500)
    User.where(pii_shredded_at: nil).where("pii_shred_after <= ?", now).limit(limit).to_a.count { shred!(_1) }
  end

  def shred!(user)
    raise Error, "account is not closed" unless user.closed_at
    User.transaction(requires_new: true) do
      KycApplication.where(user_id: user.id).find_each(&:reseal_legacy!)    # make sure nothing stays outside the sealed blob
      PiiVault.shred!(user)
      tomb = "closed-#{user.id}"
      user.update_columns(full_name: "Closed customer", email_address: "#{tomb}@closed.invalid", phone: nil, cnic: nil, handle: nil,
                          totp_secret: nil, totp_enabled: false, password_digest: BCrypt::Password.create(SecureRandom.hex(32)), updated_at: Time.current)
      Account.where(user_id: user.id).update_all(name: "Closed customer wallet", updated_at: Time.current)
      AuditLog.record!("account.pii_shredded", subject: tomb, user: nil, kyc_records: KycApplication.where(user_id: user.id).count)
    end
    true
  end
end
