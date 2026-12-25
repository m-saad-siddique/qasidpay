# W8 chain oracle (runs inside web): ground truth after a chain attack suite / drill.
# One JSON line with "ok". Read-only: never changes the ledger or the chain.
cid = Chain.chain_id
checks = {}
%w[test live].each do |mode|
  r = Chain::AnchorCheck.call(mode:)
  checks["anchors_#{mode}"] = { status: r.status, problems: r.problems.first(3), stats: r.stats }
end
dups = Chain::Settlement.group(:chain_id, :mode, :reference).having("count(*) > 1").count.size
dup_anchor = Chain::Anchor.group(:chain_id, :mode, :height).having("count(*) > 1").count.size
nonce_dups = Chain::Tx.group(:chain_id, :from_address, :nonce).having("count(*) > 1").count.size
stuck = Chain::Tx.open.where(chain_id: cid).where("created_at < ?", 2.minutes.ago).count
failed_legs = Chain::Settlement.where(chain_id: cid, status: "failed").count
health = Chain::Health.snapshot
db_confirmed = Chain::Settlement.where(chain_id: cid, status: "confirmed").count
onchain = (Chain::Contract.deployed("InstantSettlement").read(:recordCount) rescue nil)
validators = health["nodes"].count { |n| n["validator"] }
out = { ok: checks.values.all? { |c| c[:status] != "failed" } && dups.zero? && dup_anchor.zero? && nonce_dups.zero? &&
            stuck.zero? && failed_legs.zero? && health["up"] == 4 && validators == 4 && Chain::Relayer.leader_alive?,
        chain_id: cid, checks:, duplicate_settlement_refs: dups, duplicate_anchor_heights: dup_anchor, duplicate_nonces: nonce_dups,
        open_txs_older_than_2min: stuck, failed_legs:, validators_up: health["up"], validators_in_set: validators,
        heads: health["nodes"].map { |n| n["head"] }, peers: health["nodes"].map { |n| n["peers"] },
        relayer_leader: Chain::Relayer.leader_alive?, receipts_db_confirmed: db_confirmed, contract_record_count: onchain }
puts out.to_json
