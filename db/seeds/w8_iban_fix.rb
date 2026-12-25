# W8 layers: repair IBANs stored before the ISO 13616 MOD 97-10 check (Iban) existed. Idempotent:
#   docker compose exec -T web bin/rails runner db/seeds/w8_iban_fix.rb      (dry run: DRY=1)
# Validation is never weakened. Rows are fixed like this:
#  1. Known sandbox seed values whose check digits were made up -> the same BBAN with correct check digits
#     (KNOWN below; only our own demo data, never a guess about a real customer's account).
#  2. Any other invalid merchant settlement IBAN -> cleared (nil) and audited; the merchant must enter a
#     valid one (payouts to a wrong account are worse than a held payout). Junk from fuzzing ends here.
#  3. Invalid saved payees (Beneficiary, encrypted) -> reported and unverified, so they can't be paid
#     until re-added (RaastService.send! refuses unverified payees).
# Prints one JSON line.
KNOWN = { "PK36MEZN0000001123456702" => "PK40MEZN0000001123456702" }.freeze
dry = ENV["DRY"] == "1"
out = { dry:, merchants_fixed: [], merchants_cleared: [], beneficiaries_unverified: [] }

Merchant.where.not(settlement_iban: nil).find_each do |m|
  next if Iban.valid?(m.settlement_iban, country: "PK")
  norm = Iban.normalize(m.settlement_iban)
  if (good = KNOWN[norm])
    out[:merchants_fixed] << m.id
    next if dry
    m.update!(settlement_iban: good)
    AuditLog.record!("w8.iban_fixed", subject: m.public_id, field: "settlement_iban", reason: "seed check digits")
  else
    out[:merchants_cleared] << m.id
    next if dry
    m.update!(settlement_iban: nil)
    AuditLog.record!("w8.iban_cleared", subject: m.public_id, field: "settlement_iban", reason: Iban.error(norm, country: "PK"))
  end
end

Beneficiary.where(kind: "iban").find_each do |b|
  next if Iban.valid?(b.iban, country: "PK")
  out[:beneficiaries_unverified] << b.id
  next if dry || b.verified_at.nil?
  b.update_columns(verified_at: nil)   # validation would refuse a save of this row; only the flag changes
  AuditLog.record!("w8.iban_payee_unverified", subject: b.public_id, user: b.user)
end

out[:remaining_invalid] = Merchant.where.not(settlement_iban: nil).count { !Iban.valid?(_1.settlement_iban, country: "PK") } +
                          Beneficiary.where(kind: "iban").count { !Iban.valid?(_1.iban, country: "PK") && _1.verified_at }
puts out.to_json
