# W8 chain suite setup (runs inside web): public facts the attacker could read from the
# explorer anyway - contract addresses, the operator address, one old signed operator tx.
cid = Chain.chain_id
contracts = Chain::DeployedContract.where(chain_id: cid).pluck(:name, :address).to_h
owner = Chain::Tx.where(chain_id: cid, kind: "deploy").order(:id).pick(:from_address)
operator = Chain::Tx.where(chain_id: cid).order(id: :desc).pick(:from_address)
old = Chain::Tx.where(chain_id: cid, status: "confirmed", kind: %w[settlement anchor]).order(:id).first
recent = Chain::Tx.where(chain_id: cid, status: "confirmed", kind: "settlement").order(id: :desc).first
puts JSON.generate(chain_id: cid, contracts:, owner:, operator:,
                   nodes: Chain.nodes.map { |n| n.slice("name", "service", "address", "ip") },
                   old_tx: old && { hash: old.tx_hash, raw: old.raw_tx, nonce: old.nonce, kind: old.kind, block: old.block_number },
                   recent_tx: recent && { hash: recent.tx_hash, raw: recent.raw_tx, nonce: recent.nonce },
                   record_count: (Chain::Contract.deployed("InstantSettlement").read(:recordCount) rescue nil),
                   latest_height: (Chain::Contract.deployed("LedgerAnchor").read(:latestHeight, 0) rescue nil))
