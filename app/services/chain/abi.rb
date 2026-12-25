# Solidity ABI encoding/decoding for the types our contracts use:
#   uintN, bool, address, bytes32, static tuples, and dynamic arrays of those.
# Params are the ABI JSON hashes ({"type" => "uint64", "components" => [...]}).
module Chain
  module Abi
    module_function

    def hex_to_bin(hex) = [hex.to_s.delete_prefix("0x")].pack("H*")
    def bin_to_hex(bin) = "0x" + bin.unpack1("H*")
    def word(int) = [int.to_s(16).rjust(64, "0")].pack("H*")

    def signature(item) = "#{item['name']}(#{item['inputs'].map { |p| canonical(p) }.join(',')})"
    def selector(item) = Keccak.digest(signature(item)).byteslice(0, 4)

    def canonical(p)
      t = p["type"]
      return "(#{p['components'].map { |c| canonical(c) }.join(',')})#{t.delete_prefix('tuple')}" if t.start_with?("tuple")
      t
    end

    def array?(p) = p["type"].end_with?("[]")
    def element(p) = p.merge("type" => p["type"].delete_suffix("[]"))
    def static_size(p) = p["type"] == "tuple" ? p["components"].sum { |c| static_size(c) } : 32

    # ---------------------------------------------------------------- encode
    def encode(params, values)
      head_size = params.sum { |p| array?(p) ? 32 : static_size(p) }
      heads = +"".b
      tails = +"".b
      params.zip(values).each do |p, v|
        if array?(p)
          heads << word(head_size + tails.bytesize)
          el = element(p)
          tails << word(v.size) << v.map { |x| encode_static(el, x) }.join.b
        else
          heads << encode_static(p, v)
        end
      end
      heads + tails
    end

    def encode_static(p, v)
      case p["type"]
      when "tuple"
        p["components"].each_with_index.map { |c, i| encode_static(c, v.is_a?(Hash) ? v.fetch(c["name"]) { v.fetch(c["name"].to_sym) } : v[i]) }.join.b
      when /\Auint(\d*)\z/
        n = Integer(v)
        bits = $1.empty? ? 256 : $1.to_i
        raise ArgumentError, "#{p['type']} out of range: #{n}" if n.negative? || n.bit_length > bits
        word(n)
      when "bool" then word(v ? 1 : 0)
      when "address"
        h = v.to_s.delete_prefix("0x")
        raise ArgumentError, "bad address #{v}" unless h.match?(/\A\h{40}\z/)
        hex_to_bin(h.rjust(64, "0"))
      when "bytes32"
        h = v.to_s.delete_prefix("0x")
        raise ArgumentError, "bytes32 needs 64 hex chars" unless h.match?(/\A\h{64}\z/)
        hex_to_bin(h)
      else
        raise ArgumentError, "unsupported ABI type #{p['type']}"
      end
    end

    # ---------------------------------------------------------------- decode (static params)
    def decode(params, bin)
      off = 0
      params.each_with_object({}) do |p, out|
        val, off = decode_static(p, bin, off)
        out[p["name"].presence || out.size.to_s] = val
      end
    end

    def decode_static(p, bin, off)
      case p["type"]
      when "tuple"
        h = {}
        p["components"].each { |c| h[c["name"]], off = decode_static(c, bin, off) }
        [h, off]
      else
        w = bin.byteslice(off, 32) or raise ArgumentError, "ABI data too short"
        [decode_word(p["type"], w), off + 32]
      end
    end

    def decode_word(type, w)
      case type
      when /\Auint/ then w.unpack1("H*").to_i(16)
      when "bool" then w.unpack1("H*").to_i(16) == 1
      when "address" then "0x" + w.unpack1("H*")[-40..]
      when "bytes32" then "0x" + w.unpack1("H*")
      else raise ArgumentError, "unsupported ABI type #{type}"
      end
    end
  end
end
