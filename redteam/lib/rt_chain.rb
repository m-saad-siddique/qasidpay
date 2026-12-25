# W8 chain red team: the attacker's Ethereum toolkit (runs in the redteam / redteam-chain box).
#
# The attacker box has the app's public, pure-Ruby crypto (keccak, RLP, secp256k1, ABI,
# EIP-155 signing) because the ci image carries the source; it has NO operator key, no vault,
# no DB. Everything here is what an outsider who stole a network position could do.
#
#   RT::Eth.rpc(url, "eth_blockNumber")          -> { "result" => ... } or { "error" => ... } or { "transport" => "ECONNREFUSED" }
#   RT::Eth.fresh_key                            -> a brand-new secp256k1 key (never allowlisted)
#   RT::Eth.raw_tx(key, chain_id:, nonce:, to:, data:)   EIP-155 signed raw tx
#   RT::Eth.unprotected_tx(key, ...)             pre-EIP-155 (v = 27/28) raw tx: replayable on any chain
#   RT::Eth.data("LedgerAnchor", :anchor, ...)    ABI call data (the ABI is public)
require_relative "rt"

class Object
  def presence = (respond_to?(:empty?) ? (empty? ? nil : self) : self) unless method_defined?(:presence)
end

module Chain
  class Error < StandardError; end
end
APP_SRC = ENV.fetch("RT_APP_SRC", "/rails")
%w[keccak rlp abi key transaction].each { |f| require File.join(APP_SRC, "app/services/chain/#{f}") }

module RT
  module Eth
    # JSON-RPC lives on the chain_rpc network (10.78.0.1N) - addressed by IP because this box also
    # sits on the P2P network, where the same container names resolve to the 10.77 addresses.
    NODES = (1..4).map { |n| "http://10.78.0.1#{n}:8545" }.freeze
    NODE_IPS = (1..4).map { |n| "10.77.0.1#{n}" }.freeze    # validator P2P addresses (chain network)
    DEV = "http://chain-dev:8545"
    LIVE_CHAIN = 7337
    DEV_CHAIN = 7338
    ZERO32 = "0x" + "00" * 32

    module_function

    def pre = (@pre ||= (JSON.parse(File.read(File.expand_path("../tmp/chain.pre.json", __dir__))) rescue {}))

    # One JSON-RPC call (or a batch when `payload` is an Array). Never raises: transport errors
    # come back as { "transport" => ... } so a refusal is evidence, not a crash.
    def rpc(url, method = nil, *params, payload: nil, timeout: 4, headers: {}, raw: nil)
      uri = URI(url)
      body = raw || JSON.generate(payload || { jsonrpc: "2.0", id: 1, method:, params: })
      http = Net::HTTP.new(uri.host, uri.port)
      http.open_timeout = timeout
      http.read_timeout = timeout
      req = Net::HTTP::Post.new(uri.request_uri.presence || "/", { "Content-Type" => "application/json" }.merge(headers))
      req.body = body
      res = http.start { |h| h.request(req) }
      parsed = (JSON.parse(res.body) rescue { "http" => res.code, "body" => res.body.to_s[0, 200] })
      parsed.is_a?(Hash) ? parsed.merge("http" => res.code) : { "http" => res.code, "batch" => parsed }
    rescue SystemCallError, IOError, Timeout::Error, SocketError, Net::HTTPBadResponse, EOFError => e
      { "transport" => e.class.name.split("::").last }
    end

    def result(url, method, *params) = rpc(url, method, *params)["result"]
    def err(res) = res["error"] ? "#{res['error']['code']} #{res['error']['message']}"[0, 160] : (res["transport"] || "HTTP #{res['http']}")

    def tcp_open?(host, port, timeout: 2)
      Socket.tcp(host, port, connect_timeout: timeout).close
      "open"
    rescue => e
      e.class.name.split("::").last
    end

    def fresh_key = Chain::Key.new(SecureRandom.hex(32))

    def artifacts = (@art ||= JSON.parse(File.read(File.join(APP_SRC, "chain/build/contracts.json")))["contracts"].transform_keys { |k| k.split(":").last })
    def abi(name) = artifacts.fetch(name)["abi"].then { |a| a.is_a?(String) ? JSON.parse(a) : a }
    def fn(name, f) = abi(name).find { |i| i["type"] == "function" && i["name"] == f.to_s }

    def data(name, f, *args)
      d = fn(name, f)
      Chain::Abi.bin_to_hex(Chain::Abi.selector(d) + Chain::Abi.encode(d["inputs"], args))
    end

    def decode_error(hex)
      bin = Chain::Abi.hex_to_bin(hex.to_s)
      return nil if bin.bytesize < 4
      %w[LedgerAnchor InstantSettlement].each do |n|
        e = abi(n).select { |i| i["type"] == "error" }.find { |x| Chain::Abi.selector(x) == bin.byteslice(0, 4) }
        return e["name"] if e
      end
      nil
    end

    def raw_tx(key, chain_id:, nonce:, to:, data: "0x", gas: 500_000)
      Chain::Transaction.sign(key:, chain_id:, nonce:, to:, data: Chain::Abi.hex_to_bin(data), gas:)
    end

    # Pre-EIP-155 signature (v = 27/28): the chain id is NOT in the signed payload, so the same
    # bytes are valid on every chain that accepts unprotected transactions.
    def unprotected_tx(key, nonce:, to:, data: "0x", gas: 100_000)
      fields = [nonce, 0, gas, Chain::Abi.hex_to_bin(to), 0, Chain::Abi.hex_to_bin(data)]
      r, s, recid = key.sign(Chain::Keccak.digest(Chain::Rlp.encode(fields)))
      raw = Chain::Rlp.encode(fields + [27 + recid, r, s])
      [Chain::Abi.bin_to_hex(raw), "0x" + Chain::Keccak.hexdigest(raw)]
    end

    # v of a legacy raw tx (to prove EIP-155 protection of the operator's transactions).
    def legacy_v(raw_hex)
      bin = Chain::Abi.hex_to_bin(raw_hex)
      items = rlp_decode(bin).first
      items[6].unpack1("H*").to_i(16)
    end

    def rlp_decode(bin, off = 0)
      b = bin.getbyte(off)
      if b < 0x80 then [bin.byteslice(off, 1), off + 1]
      elsif b <= 0xb7 then [bin.byteslice(off + 1, b - 0x80), off + 1 + b - 0x80]
      elsif b <= 0xbf
        ll = b - 0xb7; l = bin.byteslice(off + 1, ll).unpack1("H*").to_i(16)
        [bin.byteslice(off + 1 + ll, l), off + 1 + ll + l]
      else
        if b <= 0xf7 then l = b - 0xc0; start = off + 1
        else ll = b - 0xf7; l = bin.byteslice(off + 1, ll).unpack1("H*").to_i(16); start = off + 1 + ll
        end
        items = []; pos = start
        while pos < start + l
          item, pos = rlp_decode(bin, pos)
          items << item
        end
        [items, start + l]
      end
    end

    def block_hashes(url, from, to)
      calls = (from..to).map { |n| { jsonrpc: "2.0", id: n, method: "eth_getBlockByNumber", params: ["0x#{n.to_s(16)}", false] } }
      out = {}
      calls.each_slice(200) do |sl|
        res = rpc(url, payload: sl, timeout: 10)
        Array(res["batch"]).each { |r| out[r["id"]] = r.dig("result", "hash") if r["result"] }
      end
      out
    end
  end
end
