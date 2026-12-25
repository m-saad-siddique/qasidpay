# Legacy (type 0) Ethereum transaction with EIP-155 replay protection.
# QasidChain is zero-gas (genesis zeroBaseFee + --min-gas-price=0), so gasPrice is 0:
# gas still METERS execution (stops runaway loops) but nobody pays for it.
module Chain
  module Transaction
    Signed = Data.define(:raw, :hash, :nonce, :to)

    module_function

    def sign(key:, chain_id:, nonce:, to:, data:, gas:, gas_price: 0, value: 0)
      to_bin = to ? Abi.hex_to_bin(to) : "".b
      fields = [nonce, gas_price, gas, to_bin, value, data.b]
      sighash = Keccak.digest(Rlp.encode(fields + [chain_id, 0, 0]))
      r, s, recid = key.sign(sighash)
      raw = Rlp.encode(fields + [recid + chain_id * 2 + 35, r, s])
      Signed.new(raw: Abi.bin_to_hex(raw), hash: "0x" + Keccak.hexdigest(raw), nonce:, to:)
    end

    # Signing hash only (used by tests against the EIP-155 reference vector).
    def signing_hash(chain_id:, nonce:, to:, data:, gas:, gas_price: 0, value: 0)
      Keccak.digest(Rlp.encode([nonce, gas_price, gas, to ? Abi.hex_to_bin(to) : "".b, value, data.b, chain_id, 0, 0]))
    end

    # CREATE address = keccak(rlp([sender, nonce]))[12..]
    def contract_address(sender, nonce)
      "0x" + Keccak.hexdigest(Rlp.encode([Abi.hex_to_bin(sender), nonce]))[-40..]
    end
  end
end
