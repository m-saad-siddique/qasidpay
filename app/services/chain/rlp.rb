# Recursive Length Prefix - Ethereum's wire encoding for transactions.
# Strings are byte strings, Integers are big-endian with no leading zeros (0 = empty).
module Chain
  module Rlp
    module_function

    def encode(item)
      case item
      when Array
        payload = item.map { |i| encode(i) }.join.b
        prefix(payload.bytesize, 0xc0) + payload
      when Integer
        raise ArgumentError, "negative integer" if item.negative?
        encode(int_bytes(item))
      when String
        bytes = item.b
        return bytes if bytes.bytesize == 1 && bytes.getbyte(0) < 0x80
        prefix(bytes.bytesize, 0x80) + bytes
      else
        raise ArgumentError, "cannot RLP-encode #{item.class}"
      end
    end

    def int_bytes(n) = n.zero? ? "".b : [n.to_s(16).rjust((n.bit_length + 7) / 8 * 2, "0")].pack("H*")

    def prefix(len, offset)
      return [offset + len].pack("C") if len < 56
      lb = int_bytes(len)
      [offset + 55 + lb.bytesize].pack("C") + lb
    end
  end
end
