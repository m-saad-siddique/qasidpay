# QasidChain - the permissioned settlement chain next to the Postgres ledger.
#
#   Postgres ledger  = the legal book of record (money moves ONLY via Ledger.post!)
#   QasidChain       = shared, replicated, tamper-evident settlement layer:
#                      LedgerAnchor (every sealed ledger block) and
#                      InstantSettlement (every settlement leg's receipt).
#
# Writes go through ONE process (Chain::Relayer, the only holder of the signer key).
# Web requests only READ the chain (explorer, verifier).
module Chain
  class Error < StandardError; end
  class Unreachable < Error; end
  class RpcError < Error
    attr_reader :code, :data
    def initialize(msg, code: nil, data: nil) = (@code = code; @data = data; super(msg))
  end

  MODES = { "test" => 0, "live" => 1 }.freeze
  KINDS = { "instant" => 0, "refund" => 1, "batch" => 2 }.freeze
  ARTIFACTS = Rails.root.join("chain/build/contracts.json")

  # Test env talks to the single-node dev chain; everything else to the 4 validators.
  DEFAULT_URLS = (1..4).map { |n| "http://chain-node-#{n}:8545" }.freeze

  module_function

  def table_name_prefix = "chain_"

  def rpc_urls
    ENV["CHAIN_RPC_URLS"].presence&.split(",") || (Rails.env.test? ? ["http://chain-dev:8545"] : DEFAULT_URLS)
  end

  def rpc = (@rpc ||= Rpc.new(rpc_urls))
  def reset! = (@rpc = nil; @signer = nil)

  # Fixed by the genesis files (chain/config/qbft-*.json); the relayer checks it
  # against eth_chainId at boot. Never needs the chain to be up (money flows don't wait).
  def chain_id = Integer(ENV.fetch("CHAIN_ID") { Rails.env.test? ? 7338 : 7337 })

  # Wake the relayer right after commit (LISTEN qasidchain). Transactional: if the
  # surrounding transaction rolls back, no notification is sent.
  def notify!(conn = ActiveRecord::Base.connection) = conn.execute("NOTIFY qasidchain")

  # The operator key: only present in the relayer container (file mount).
  # Tests use a throwaway dev key on the unpermissioned dev chain.
  def signer
    @signer ||= if Rails.env.test?
      Key.new(ENV.fetch("CHAIN_TEST_KEY", "8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63"))
    else
      Key.from_file(ENV.fetch("CHAIN_SIGNER_KEY_FILE", "/run/chain-signer/key"))
    end
  end

  def signer_available?
    Rails.env.test? || File.readable?(ENV.fetch("CHAIN_SIGNER_KEY_FILE", "/run/chain-signer/key"))
  end

  def sha256_hex(s) = OpenSSL::Digest::SHA256.hexdigest(s)
  def merchant_hash(merchant) = sha256_hex("merchant:#{merchant.public_id}")
  def ref_hash(mode, reference) = sha256_hex("#{mode}:#{reference}")

  # Validator metadata written by chain-init (names, addresses, RPC urls).
  # The relayer (which mounts the config volume) publishes them to the shared cache
  # for the web processes.
  def nodes
    path = ENV["CHAIN_NODES_FILE"]
    list = begin
      JSON.parse(File.read(path)) if path && File.exist?(path)
    rescue JSON::ParserError
      nil
    end
    if list
      Rails.cache.write("qasidchain:nodes", list) unless Rails.env.test?
      return list
    end
    Rails.cache.read("qasidchain:nodes") ||
      rpc_urls.each_with_index.map { |u, i| { "name" => "validator-#{i + 1}", "rpc" => u, "service" => URI(u).host } }
  end
end
