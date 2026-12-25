# A secp256k1 signing key (Ethereum account) built on Ruby's OpenSSL - no native
# gems. Signs 32-byte hashes, returns (r, s, recovery id) with low-s (EIP-2).
#
# The relayer loads its key from a FILE (CHAIN_SIGNER_KEY_FILE, default
# /run/chain-signer/key): the vault workstream can render the secret to that
# path (e.g. from secret/qasidpay/chain) without any code change.
module Chain
  class Key
    GROUP = OpenSSL::PKey::EC::Group.new("secp256k1")
    N = GROUP.order
    HALF_N = N.to_i / 2

    attr_reader :address

    def self.from_file(path)
      hex = File.read(path).strip.delete_prefix("0x")
      raise ArgumentError, "signer key file must hold 32 bytes hex" unless hex.match?(/\A\h{64}\z/)
      new(hex)
    end

    def initialize(private_hex)
      @d = OpenSSL::BN.new(private_hex.delete_prefix("0x"), 16)
      raise ArgumentError, "invalid secp256k1 private key" unless @d > 0 && @d < N
      @pub = GROUP.generator.mul(@d)
      der = OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::Integer(1),
        OpenSSL::ASN1::OctetString([private_hex.delete_prefix("0x").rjust(64, "0")].pack("H*")),
        OpenSSL::ASN1::ObjectId("secp256k1", 0, :EXPLICIT),
        OpenSSL::ASN1::BitString(@pub.to_octet_string(:uncompressed), 1, :EXPLICIT)
      ]).to_der
      @pkey = OpenSSL::PKey::EC.new(der)
      @address = self.class.address_of(@pub)
    end

    def self.address_of(point)
      "0x" + Keccak.hexdigest(point.to_octet_string(:uncompressed).byteslice(1, 64))[-40..]
    end

    # Returns [r, s, recid] as Integers.
    def sign(hash32)
      raise ArgumentError, "need a 32-byte hash" unless hash32.bytesize == 32
      seq = OpenSSL::ASN1.decode(@pkey.dsa_sign_asn1(hash32))
      r, s = seq.value.map { |v| v.value.to_i }
      s = N.to_i - s if s > HALF_N
      recid = [0, 1].find { |id| self.class.recover(hash32, r, s, id) == @address } or raise "signature recovery failed"
      [r, s, recid]
    end

    # Public-key recovery (what the chain does to learn who signed a tx).
    def self.recover(hash32, r, s, recid)
      r, s = OpenSSL::BN.new(r.to_s), OpenSSL::BN.new(s.to_s)
      x = [r.to_s(16).rjust(64, "0")].pack("H*")
      point = OpenSSL::PKey::EC::Point.new(GROUP, OpenSSL::BN.new([recid.even? ? 2 : 3].pack("C") + x, 2))
      e = OpenSSL::BN.new(hash32, 2)
      rinv = r.mod_inverse(N)
      u1 = (s * rinv) % N
      u2 = ((N - (e % N)) * rinv) % N
      address_of(point.mul(u1, u2))
    rescue OpenSSL::PKey::EC::Point::Error
      nil
    end
  end
end
