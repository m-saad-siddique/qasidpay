# A compiled contract (ABI + bytecode from chain/build/contracts.json, built by
# chain/bin/compile) optionally bound to an address.
module Chain
  class Contract
    NAMES = %w[LedgerAnchor InstantSettlement].freeze

    attr_reader :name, :address, :abi

    def self.artifacts
      @artifacts ||= JSON.parse(File.read(ARTIFACTS)).fetch("contracts").transform_keys { |k| k.split(":").last }
    end

    # Bound to the deployed address for the current chain (from chain_contracts).
    def self.deployed(name)
      row = Chain::DeployedContract.find_by(chain_id: Chain.chain_id, name:) or raise Error, "#{name} not deployed on chain #{Chain.chain_id}"
      new(name, row.address)
    end

    def initialize(name, address = nil)
      art = self.class.artifacts.fetch(name)
      @name = name
      @address = address&.downcase
      @abi = art["abi"].is_a?(String) ? JSON.parse(art["abi"]) : art["abi"]
      @bytecode = art.fetch("bin")
    end

    def bytecode = Abi.hex_to_bin(@bytecode)
    def code_sha256 = Chain.sha256_hex(@bytecode)

    def function(fn) = @abi.find { |i| i["type"] == "function" && i["name"] == fn.to_s } || raise(ArgumentError, "#{name}.#{fn} not in ABI")

    def call_data(fn, *args)
      f = function(fn)
      Abi.selector(f) + Abi.encode(f["inputs"], args)
    end

    # Read-only call against the latest block.
    def read(fn, *args, rpc: Chain.rpc)
      out = rpc.call("eth_call", { to: address, data: Abi.bin_to_hex(call_data(fn, *args)) }, "latest")
      decode_output(fn, out)
    end

    def read_call(fn, *args) = ["eth_call", [{ to: address, data: Abi.bin_to_hex(call_data(fn, *args)) }, "latest"]]

    def decode_output(fn, hex)
      vals = Abi.decode(function(fn)["outputs"], Abi.hex_to_bin(hex))
      vals.size == 1 ? vals.values.first : vals
    end

    # ---------------------------------------------------------------- events
    def events
      @events ||= @abi.select { |i| i["type"] == "event" }.index_by { |e| "0x" + Keccak.hexdigest(Abi.signature(e)) }
    end

    def topic(event_name) = events.find { |_, e| e["name"] == event_name }&.first

    def decode_log(log)
      ev = events[log["topics"]&.first] or return nil
      indexed = ev["inputs"].select { |i| i["indexed"] }
      args = {}
      indexed.each_with_index { |p, i| args[p["name"]] = Abi.decode_word(p["type"], Abi.hex_to_bin(log["topics"][i + 1])) }
      args.merge!(Abi.decode(ev["inputs"].reject { |i| i["indexed"] }, Abi.hex_to_bin(log["data"])))
      { event: ev["name"], args:, contract: name, address: log["address"], log_index: log["logIndex"].to_i(16) }
    end

    # Custom-error revert data -> "HeightOutOfOrder(mode: 1, expected: 5, got: 7)"
    def decode_error(hex)
      bin = Abi.hex_to_bin(hex.to_s)
      return nil if bin.bytesize < 4
      err = @abi.select { |i| i["type"] == "error" }.find { |e| Abi.selector(e) == bin.byteslice(0, 4) }
      return nil unless err
      args = Abi.decode(err["inputs"], bin.byteslice(4..))
      "#{err['name']}(#{args.map { |k, v| "#{k}: #{v}" }.join(', ')})"
    rescue ArgumentError
      nil
    end
  end
end
