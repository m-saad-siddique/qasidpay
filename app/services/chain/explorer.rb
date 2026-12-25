# Read-side of the explorer: blocks / transactions straight from the chain,
# decoded with our contract ABIs, joined with what the ledger knows.
module Chain
  module Explorer
    module_function

    def contracts
      DeployedContract.where(chain_id: Chain.chain_id).to_h { |r| [r.address.downcase, Contract.new(r.name, r.address)] }
    end

    def block(number, rpc: Chain.rpc)
      b = rpc.call("eth_getBlockByNumber", "0x#{Integer(number).to_s(16)}", true) or return nil
      known = contracts
      receipts = rpc.batch_results(b["transactions"].map { |t| ["eth_getTransactionReceipt", [t["hash"]]] })
      txs = b["transactions"].zip(receipts).map { |t, r| decode_tx(t, r, known) }
      { number: b["number"].to_i(16), hash: b["hash"], parent: b["parentHash"], proposer: b["miner"],
        time: Time.zone.at(b["timestamp"].to_i(16)), gas_used: b["gasUsed"].to_i(16), gas_limit: b["gasLimit"].to_i(16),
        size: b["size"].to_i(16), extra: b["extraData"], txs: }
    end

    def tx(hash, rpc: Chain.rpc)
      t, r = rpc.batch_results([["eth_getTransactionByHash", [hash]], ["eth_getTransactionReceipt", [hash]]])
      return nil unless t
      decode_tx(t, r, contracts)
    end

    def decode_tx(t, receipt, known)
      to = t["to"]&.downcase
      contract = known[to] || (known[receipt["contractAddress"]&.downcase] if receipt && t["to"].nil?)
      call = decode_call(contract, t["input"]) if contract && to
      { hash: t["hash"], from: t["from"], to: t["to"], nonce: t["nonce"].to_i(16), block: t["blockNumber"]&.to_i(16),
        contract: contract&.name, created: receipt&.dig("contractAddress"), call:,
        status: receipt && (receipt["status"] == "0x1" ? "confirmed" : "reverted"), gas_used: receipt&.dig("gasUsed")&.to_i(16),
        revert: (contract&.decode_error(receipt["revertReason"]) if receipt && receipt["status"] != "0x1"),
        events: Array(receipt&.dig("logs")).filter_map { |l| known[l["address"].downcase]&.decode_log(l) },
        record: Chain::Tx.find_by(tx_hash: t["hash"]) }
    end

    def decode_call(contract, input)
      bin = Abi.hex_to_bin(input)
      fn = contract.abi.find { |i| i["type"] == "function" && Abi.selector(i) == bin.byteslice(0, 4) } or return nil
      args = if fn["name"] == "recordBatch"
        legs_from_batch(bin.byteslice(4..), fn)
      else
        Abi.decode(fn["inputs"], bin.byteslice(4..))
      end
      { name: fn["name"], args: }
    rescue ArgumentError
      nil
    end

    # recordBatch(Leg[]): offset, length, then static tuples.
    def legs_from_batch(data, fn)
      comps = fn["inputs"][0].merge("type" => "tuple")
      n = data.byteslice(32, 32).unpack1("H*").to_i(16)
      size = Abi.static_size(comps)
      { "legs" => Array.new(n) { |i| Abi.decode_static(comps, data, 64 + i * size).first } }
    end

    # "Verify" button: recompute the DB block from its entries and compare with the chain.
    def verify_anchor(mode:, height:, rpc: Chain.rpc)
      b = LedgerBlock.find_by(mode:, height:) or return { ok: false, error: "no such ledger block" }
      hashes = JournalEntry.where(ledger_block_id: b.id).order(:id).pluck(:entry_hash)
      root = Ledger::Merkle.root(hashes)
      recomputed = Ledger.block_hash(height: b.height, mode:, prev_hash: b.prev_hash, merkle_root: root,
                                     entries_count: hashes.size, sealed_at: b.sealed_at, audit_head: b.try(:audit_head))
      onchain = Contract.deployed("LedgerAnchor").read(:getAnchor, MODES.fetch(mode), b.height, rpc:)
      chain_hash = onchain["blockHash"].delete_prefix("0x")
      { ok: recomputed == b.block_hash && chain_hash == b.block_hash && root == b.merkle_root,
        mode:, height: b.height, db_hash: b.block_hash, recomputed:, chain_hash:, merkle_ok: root == b.merkle_root,
        entries: hashes.size, anchored: chain_hash != "0" * 64,
        anchored_at: (Time.zone.at(onchain["anchoredAt"]) if onchain["anchoredAt"].to_i.positive?),
        anchor: Chain::Anchor.find_by(ledger_block_id: b.id) }
    rescue Chain::Error => e
      { ok: false, mode:, height:, error: "chain unreachable: #{e.message.first(100)}" }
    end
  end
end
