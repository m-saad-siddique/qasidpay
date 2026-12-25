# W8 layers: write-ahead signed audit of every money mutation (docs/upgrade/W8-parts/layers-controls.md).
#
#   1. per entry, IN THE SAME TRANSACTION as the entry (Ledger.post!): a ledger_audit_records row
#        mac = HMAC-SHA256(K, "v1|mode|entry id|reference|kind|lines digest|entry hash")
#      K is derived inside the vault (transit HMAC of a fixed label with the non-exportable key
#      "qasidpay-audit-mac"; key version stored per row) and cached in process memory: no network
#      round trip per entry. A database-only attacker (stolen DB credentials, a restored dump, a
#      superuser who disables the triggers) cannot write an entry with a valid MAC.
#   2. every few seconds (LedgerSealJob, before the Merkle block): the records whose transactions
#      have all finished (txid below the snapshot horizon, like BalanceCheckpoint) are chained -
#        head = sha256(... sha256(sha256(prev_head + mac1) + mac2) ...)
#      and the link is signed by the vault (transit ed25519 key "qasidpay-audit-sign", the private
#      key never leaves the vault) -> ledger_audit_seals. One signature per batch, not per entry.
#   3. the newest seal's head is folded into the next ledger block's hash (ledger_blocks.audit_head,
#      Ledger.block_hash) -> anchored on QasidChain by the existing LedgerAnchor contract (no
#      contract change): rewriting the audit chain after anchoring contradicts the chain.
#
# Verification (LedgerVerifier "audit_chain", LedgerMonitor incrementally): every record's MAC
# against the entry AS IT IS NOW (reference, kind, entry hash, postings), every seal's link, head
# and signature (verified locally with the public key), every entry since the start covered once,
# every anchored block's audit head equal to its seal.
module LedgerAudit
  LABEL = "qasidpay-ledger-audit-mac:v1"
  GENESIS = LedgerBlock::GENESIS
  MAC_KEY_TRIES = 3
  MAC_KEY_RETRY_S = 0.2
  module_function

  def key_base = PanVault.key_name.delete_suffix("pan")   # "qasidpay-" (live), "ci-" (ci), "local-" (dev)
  def mac_key_name = "#{key_base}audit-mac"
  def sign_key_name = "#{key_base}audit-sign"
  def vault = SecureBoot::Secrets.vault

  # ---------------------------------------------------------------- keys
  # [version, key bytes]; version nil = newest. Cached per process (and per version).
  def mac_key(version = nil)
    @mac_keys ||= {}
    @latest_at = nil if @latest_at && @latest_at < Time.now - 3600   # pick up a key rotation within the hour
    if version.nil?
      return [@latest, @mac_keys[@latest]] if @latest && @latest_at
      raise SecureBoot::Vault::Error, "MAC key unavailable (cached failure)" if @fail_until && Time.now < @fail_until
      v, k = begin
        # W8 load: a cold worker (fresh boot while the vault/network is briefly away) retries a few
        # times (bounded: 3 x 200 ms) before record! fails open - fewer unaudited entries to backfill.
        tries = 0
        begin
          derive_mac_key(nil)
        rescue SecureBoot::Vault::Error
          tries += 1
          raise if tries >= MAC_KEY_TRIES
          sleep MAC_KEY_RETRY_S
          retry
        end
      rescue SecureBoot::Vault::Error
        @fail_until = Time.now + 30   # do not ask the vault on every entry while it says no
        raise
      end
      @mac_keys[v] = k
      @latest, @latest_at = v, Time.now
      return [v, k]
    end
    @mac_keys[version] ||= derive_mac_key(version).last
    [version, @mac_keys[version]]
  end

  def derive_mac_key(version)
    if vault
      body = { input: Base64.strict_encode64(LABEL) }
      body[:key_version] = version if version
      out = vault.request(:post, "/v1/transit/hmac/#{mac_key_name}/sha2-256", body).dig("data", "hmac")
      _, ver, b64 = out.split(":", 3)
      [Integer(ver.delete_prefix("v")), Base64.strict_decode64(b64)]
    else
      raise SecureBoot::Secrets::Missing, "ledger audit needs the vault in production" if Rails.env.production?
      [0, OpenSSL::HMAC.digest("SHA256", Rails.application.secret_key_base, LABEL)]
    end
  end

  def reset_keys! = (@mac_keys = nil; @latest = nil; @latest_at = nil; @sign_pubs = nil)   # tests

  # ---------------------------------------------------------------- per entry
  def lines_digest(lines) = OpenSSL::Digest::SHA256.hexdigest(JSON.generate(lines.map { |a, d, amt, c| [Integer(a), d.to_s, Integer(amt), c.to_s] }.sort))

  def mac_for(version, entry_id:, mode:, reference:, kind:, lines_digest:, entry_hash:)
    _, k = mac_key(version)
    OpenSSL::HMAC.hexdigest("SHA256", k, ["v1", mode, entry_id, reference, kind, lines_digest, entry_hash].join("|"))
  end

  # Ledger.post!: lines = [[account_id, direction, amount, currency], ...]
  def record!(entry, lines, backfilled: false)
    ver, = begin
      mac_key
    rescue SecureBoot::Vault::Error => e
      # Rollout only: the vault key does not exist yet (bin/vault-init audit). Money keeps moving;
      # once records exist, a gap is an invariant violation (LedgerMonitor coverage -> freeze).
      Rails.logger.error("[ledger-audit] MAC key unavailable (#{e.class}: #{e.message[0, 120]}) - entry #{entry.id} not audited")
      return nil
    end
    digest = lines_digest(lines)
    mac = mac_for(ver, entry_id: entry.id, mode: entry.mode, reference: entry.reference, kind: entry.kind, lines_digest: digest, entry_hash: entry.entry_hash)
    LedgerAuditRecord.insert_all!([{ journal_entry_id: entry.id, mode: entry.mode, reference: entry.reference, kind: entry.kind,
                                     lines_digest: digest, entry_hash: entry.entry_hash, mac:, key_version: ver, backfilled:,
                                     created_at: entry.created_at }])
  end

  # Entries written before this layer existed / by an old process during the rollout (explicit
  # ops command; rows are flagged backfilled). Returns how many were added.
  def backfill!(mode:, from_id:)
    ids = JournalEntry.where(mode:).where("journal_entries.id >= ?", from_id).where.missing(:ledger_audit_record).order(:id).pluck(:id)
    ids.each_slice(1000).sum do |slice|
      entries = JournalEntry.where(id: slice).includes(:postings).to_a
      entries.each { |e| record!(e, e.postings.map { [_1.account_id, _1.direction, _1.amount_minor, _1.currency] }, backfilled: true) }
      entries.size
    end
  end

  # ---------------------------------------------------------------- sealing (chain + signature)
  def horizon = LedgerAuditRecord.uncached { LedgerAuditRecord.connection.select_value("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint").to_i }

  # Chain + sign the finished records of one book. Returns the new seal or nil.
  # horizon: (tests) a txid bound; default = the snapshot xmin (every lower txid has finished).
  def seal!(mode:, horizon: nil)
    LedgerAuditSeal.transaction do
      LedgerAuditSeal.connection.execute(LedgerAuditSeal.sanitize_sql_array(["SELECT pg_advisory_xact_lock(hashtext(?))::text", "ledger-audit-#{mode}"]))
      to = horizon || self.horizon
      prev = LedgerAuditSeal.uncached { LedgerAuditSeal.where(mode:).order(seq: :desc).first }
      from = prev ? prev.txid_to : 0
      return nil unless from < to
      rows = records_in(mode, from, to)
      return nil if rows.empty?
      prev_head = prev&.head || GENESIS
      head = chain_head(prev_head, rows.map { _1[1] })
      seq = (prev&.seq || 0) + 1
      attrs = { mode:, seq:, txid_from: from, txid_to: to, first_record_id: rows.first[0], last_record_id: rows.last[0],
                records_count: rows.size, prev_head:, head: }
      signer, ver, sig = sign(seal_payload(attrs))
      LedgerAuditSeal.create!(**attrs, signer:, key_version: ver, signature: sig, created_at: Time.current)
    end
  end

  # [[id, mac, txid], ...] ordered by id - the exact set a seal covers.
  def records_in(mode, from, to, limit: nil)
    sql = +"SELECT id, mac, txid::text::bigint FROM ledger_audit_records WHERE mode = ? AND txid >= ?::text::xid8 AND txid < ?::text::xid8 ORDER BY id"
    sql << " LIMIT #{Integer(limit)}" if limit
    LedgerAuditRecord.uncached { LedgerAuditRecord.connection.select_rows(LedgerAuditRecord.sanitize_sql_array([sql, mode, from.to_s, to.to_s])) }
                     .map { |id, mac, tx| [Integer(id), mac, Integer(tx)] }
  end

  def chain_head(prev_head, macs) = macs.reduce(prev_head) { |h, m| OpenSSL::Digest::SHA256.hexdigest(h + m) }

  def seal_payload(a)
    ["qasidpay-ledger-audit-seal:v1", a[:mode], a[:seq], a[:txid_from], a[:txid_to], a[:first_record_id], a[:last_record_id],
     a[:records_count], a[:prev_head], a[:head]].join("|")
  end

  def sign(payload)
    if vault
      sig = vault.request(:post, "/v1/transit/sign/#{sign_key_name}", { input: Base64.strict_encode64(payload) }).dig("data", "signature")
      [sign_key_name, Integer(sig.split(":")[1].delete_prefix("v")), sig]
    else
      raise SecureBoot::Secrets::Missing, "ledger audit needs the vault in production" if Rails.env.production?
      ["local", 0, "local:v0:" + Base64.strict_encode64(local_sign_key.sign(nil, payload))]
    end
  end

  def signature_valid?(seal)
    payload = seal_payload(seal.attributes.symbolize_keys)
    raw = Base64.strict_decode64(seal.signature.split(":", 3).last)
    pub = seal.signer == "local" ? local_sign_key : public_key(seal.signer, seal.key_version)
    pub.verify(nil, raw, payload)
  rescue OpenSSL::PKey::PKeyError, ArgumentError
    false
  end

  # Ed25519 public key of a transit key version (read once; verification is local).
  def public_key(name, version)
    @sign_pubs ||= {}
    @sign_pubs[[name, version]] ||= begin
      raw = Base64.strict_decode64(vault.request(:get, "/v1/transit/keys/#{name}").dig("data", "keys", version.to_s, "public_key"))
      OpenSSL::PKey.read(["302a300506032b6570032100"].pack("H*") + raw)
    end
  end

  def local_sign_key
    seed = OpenSSL::HMAC.digest("SHA256", Rails.application.secret_key_base, "qasidpay-ledger-audit-sign:v1")
    OpenSSL::PKey.read(["302e020100300506032b657004220420"].pack("H*") + seed)
  end

  # ---------------------------------------------------------------- verification
  # Records (id range or explicit ids) against the entries as they are now. Returns problems.
  def verify_records(scope, limit_problems: 50)
    problems = []
    scope.in_batches(of: 2_000) do |batch|
      recs = batch.pluck(:id, :journal_entry_id, :mode, :reference, :kind, :lines_digest, :entry_hash, :mac, :key_version)
      ids = recs.map { _1[1] }
      entries = JournalEntry.where(id: ids).pluck(:id, :mode, :reference, :kind, :entry_hash).to_h { [_1[0], _1[1..]] }
      lines = Posting.where(journal_entry_id: ids).pluck(:journal_entry_id, :account_id, :direction, :amount_minor, :currency).group_by(&:first)
      recs.each do |id, eid, mode, ref, kind, digest, ehash, mac, ver|
        e = entries[eid]
        expect = mac_for(ver, entry_id: eid, mode:, reference: ref, kind:, lines_digest: digest, entry_hash: ehash)
        why = if !ActiveSupport::SecurityUtils.secure_compare(expect, mac) then "MAC invalid (record forged or edited)"
              elsif e.nil? then "journal entry missing"
              elsif e != [mode, ref, kind, ehash] then "entry no longer matches its signed record (reference/kind/hash changed)"
              elsif lines_digest((lines[eid] || []).map { _1[1..] }) != digest then "postings no longer match the signed lines digest"
              end
        problems << "audit record #{id} (entry #{eid} #{ref}): #{why}" if why
        return problems if problems.size >= limit_problems
      end
    end
    problems
  end

  # Seals in order: link, head over the exact record set, signature.
  def verify_seals(mode:, after_seq: 0, limit_problems: 50)
    problems = []
    prev = after_seq.positive? ? LedgerAuditSeal.find_by(mode:, seq: after_seq) : nil
    LedgerAuditSeal.where(mode:).where("seq > ?", after_seq).order(:seq).each do |s|
      want_seq = (prev&.seq || 0) + 1
      problems << "audit seal #{s.seq}: sequence gap (expected #{want_seq})" if s.seq != want_seq
      problems << "audit seal #{s.seq}: prev_head does not link to seal #{s.seq - 1}" if s.prev_head != (prev&.head || GENESIS)
      problems << "audit seal #{s.seq}: txid range does not continue the previous seal" if s.txid_from != (prev&.txid_to || 0)
      rows = records_in(mode, s.txid_from, s.txid_to)
      if rows.size != s.records_count || rows.first&.first != s.first_record_id || rows.last&.first != s.last_record_id
        problems << "audit seal #{s.seq}: covers #{rows.size} records now, signed #{s.records_count} (records added or removed)"
      elsif chain_head(s.prev_head, rows.map { _1[1] }) != s.head
        problems << "audit seal #{s.seq}: head mismatch (a record's MAC changed)"
      end
      problems << "audit seal #{s.seq}: signature invalid" unless signature_valid?(s)
      prev = s
      break if problems.size >= limit_problems
    end
    problems
  end

  # Full check for LedgerVerifier. Returns [ok?, problems, stats].
  def check(mode:)
    problems = []
    start = LedgerAuditRecord.where(mode:, backfilled: false).minimum(:journal_entry_id)
    return [true, [], { records: 0, seals: 0, note: "no audited entries yet" }] unless start
    problems.concat(verify_records(LedgerAuditRecord.where(mode:)))
    problems.concat(verify_seals(mode:))
    uncovered = JournalEntry.where(mode:).where("journal_entries.id >= ?", start).where("journal_entries.created_at < ?", 30.seconds.ago).where.missing(:ledger_audit_record).count
    problems << "#{uncovered} journal entries since the audit start have no signed audit record" if uncovered.positive?
    LedgerBlock.where(mode:).where.not(audit_seal_id: nil).pluck(:height, :audit_seal_id, :audit_head).each do |h, sid, head|
      s = LedgerAuditSeal.find_by(id: sid)
      problems << "block #{h}: anchored audit head #{head} does not match seal #{sid}" unless s && s.anchor_label == head
    end
    last = LedgerAuditSeal.where(mode:).maximum(:txid_to)
    unsealed = last ? LedgerAuditRecord.where(mode:).where("txid >= ?::text::xid8", last.to_s).count : LedgerAuditRecord.where(mode:).count
    [problems.empty?, problems.first(50), { records: LedgerAuditRecord.where(mode:).count, seals: LedgerAuditSeal.where(mode:).count, unsealed:, start_entry_id: start }]
  end
end
