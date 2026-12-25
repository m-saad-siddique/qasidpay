# Keccak-256 (the pre-NIST variant Ethereum uses - NOT SHA3-256, the padding differs).
# OpenSSL >= 3.2 ships it as "KECCAK-256"; the pure-Ruby sponge below is the fallback
# and is also what the tests compare against.
module Chain
  module Keccak
    RC = [
      0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ].freeze
    # rotation offsets, lane index i = x + 5y
    ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14].freeze
    MASK = 0xFFFF_FFFF_FFFF_FFFF
    RATE = 136   # bytes, for a 256-bit output

    module_function

    def digest(data)
      native(data) || pure(data)
    end

    def hexdigest(data) = digest(data).unpack1("H*")

    def native(data)
      return nil if @native == false
      OpenSSL::Digest.new("KECCAK-256").digest(data.b)
    rescue RuntimeError, OpenSSL::Digest::DigestError
      @native = false
      nil
    end

    def pure(data)
      msg = data.b.dup
      msg << "\x01".b
      msg << ("\x00".b * ((RATE - msg.bytesize % RATE) % RATE))
      msg.setbyte(msg.bytesize - 1, msg.getbyte(msg.bytesize - 1) | 0x80)
      s = Array.new(25, 0)
      (0...msg.bytesize).step(RATE) do |off|
        msg.byteslice(off, RATE).unpack("Q<17").each_with_index { |lane, i| s[i] ^= lane }
        permute(s)
      end
      s.first(4).pack("Q<4")
    end

    def rotl(v, n) = n.zero? ? v : (((v << n) | (v >> (64 - n))) & MASK)

    def permute(s)
      b = Array.new(25, 0)
      24.times do |round|
        c = Array.new(5) { |x| s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] }
        5.times do |x|
          d = c[(x - 1) % 5] ^ rotl(c[(x + 1) % 5], 1)
          5.times { |y| s[x + 5 * y] ^= d }
        end
        25.times do |i|
          x, y = i % 5, i / 5
          b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[i], ROT[i])
        end
        5.times do |y|
          row = y * 5
          5.times { |x| s[row + x] = b[row + x] ^ ((~b[row + (x + 1) % 5] & MASK) & b[row + (x + 2) % 5]) }
        end
        s[0] ^= RC[round]
      end
      s
    end
  end
end
