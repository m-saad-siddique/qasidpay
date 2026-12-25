# Deploys LedgerAnchor + InstantSettlement once per chain (idempotent) and
# records their addresses in chain_contracts. Run by the relayer at boot.
module Chain
  module Deployer
    module_function

    def ensure!(submitter: Submitter.new, rpc: Chain.rpc, wait: 30)
      Contract::NAMES.map do |name|
        row = DeployedContract.find_by(chain_id: submitter.chain_id, name:)
        if row && rpc.call("eth_getCode", row.address, "latest").to_s.length > 2
          row
        else
          row&.destroy!   # chain was reset (new genesis): the old address holds no code
          deploy!(name, submitter:, rpc:, wait:)
        end
      end
    end

    def deploy!(name, submitter:, rpc:, wait:)
      c = Contract.new(name)
      tx = submitter.submit!(kind: "deploy", to: nil, data: c.bytecode, gas: Submitter::DEPLOY_GAS)
      receipt = nil
      (wait * 10).times do
        receipt = rpc.call("eth_getTransactionReceipt", tx.tx_hash) and break
        sleep 0.1
      end
      raise Error, "deploy of #{name} not mined within #{wait}s" unless receipt
      submitter.finalize!(tx, receipt)
      raise Error, "deploy of #{name} reverted" unless receipt["status"] == "0x1"
      DeployedContract.create!(chain_id: submitter.chain_id, name:, address: receipt["contractAddress"].downcase,
                               tx_hash: tx.tx_hash, block_number: receipt["blockNumber"].to_i(16), code_sha256: c.code_sha256)
    end

    def deployed?(chain_id = Chain.chain_id) = DeployedContract.where(chain_id:, name: Contract::NAMES).count == Contract::NAMES.size
  end
end
