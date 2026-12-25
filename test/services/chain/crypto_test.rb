require "test_helper"

# Known-answer tests for the hand-rolled Ethereum primitives (no native gems).
class Chain::CryptoTest < ActiveSupport::TestCase
  test "keccak256 matches reference vectors (native and pure Ruby)" do
    assert_equal "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", Chain::Keccak.hexdigest("")
    assert_equal "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45", Chain::Keccak.hexdigest("abc")
    long = "a" * 300   # spans several 136-byte blocks
    assert_equal Chain::Keccak.native(long).unpack1("H*"), Chain::Keccak.pure(long).unpack1("H*") if Chain::Keccak.native(long)
    assert_equal "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", Chain::Keccak.pure("").unpack1("H*")
  end

  test "function selectors and event topics" do
    assert_equal "a9059cbb", Chain::Keccak.hexdigest("transfer(address,uint256)")[0, 8]
    c = Chain::Contract.new("LedgerAnchor")
    assert_equal Chain::Keccak.hexdigest("anchor(uint8,uint64,bytes32,bytes32,bytes32,uint32,uint64)")[0, 8],
                 c.call_data(:anchor, 1, 1, "0x#{'11' * 32}", "0x#{'00' * 32}", "0x#{'22' * 32}", 3, 1).unpack1("H*")[0, 8]
    s = Chain::Contract.new("InstantSettlement")
    assert_equal "recordBatch((bytes32,bytes32,uint128,uint8,uint8,bytes32,uint64)[])", Chain::Abi.signature(s.function(:recordBatch))
  end

  test "RLP encodes the yellow-paper examples" do
    hex = ->(x) { Chain::Rlp.encode(x).unpack1("H*") }
    assert_equal "83646f67", hex.("dog")
    assert_equal "c88363617483646f67", hex.(["cat", "dog"])
    assert_equal "80", hex.("")
    assert_equal "c0", hex.([])
    assert_equal "80", hex.(0)
    assert_equal "0f", hex.(15)
    assert_equal "820400", hex.(1024)
    assert_equal "c7c0c1c0c3c0c1c0", hex.([[], [[]], [[], [[]]]])
    assert_equal "b8384c6f72656d20697073756d20646f6c6f722073697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c6974",
                 hex.("Lorem ipsum dolor sit amet, consectetur adipisicing elit")
  end

  test "secp256k1 address derivation, signing and recovery" do
    assert_equal "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", Chain::Key.new("1".rjust(64, "0")).address
    key = Chain::Key.new("46" * 32)
    assert_equal "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f", key.address
    hash = Chain::Keccak.digest("qasidchain")
    r, s, recid = key.sign(hash)
    assert s <= Chain::Key::HALF_N, "low-s (EIP-2)"
    assert_equal key.address, Chain::Key.recover(hash, r, s, recid)
    refute_equal key.address, Chain::Key.recover(hash, r, s, 1 - recid)
  end

  test "EIP-155 signing hash matches the EIP's reference vector" do
    h = Chain::Transaction.signing_hash(chain_id: 1, nonce: 9, gas_price: 20_000_000_000, gas: 21_000,
                                        to: "0x" + "35" * 20, value: 10**18, data: "")
    assert_equal "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53", h.unpack1("H*")
    signed = Chain::Transaction.sign(key: Chain::Key.new("46" * 32), chain_id: 1, nonce: 9, gas_price: 20_000_000_000,
                                     gas: 21_000, to: "0x" + "35" * 20, value: 10**18, data: "")
    # W8: ECDSA k is random, so r/s are occasionally 31 bytes and the RLP list length byte becomes
    # 0x6b/0x6a (1 run in ~128 failed before). The fields up to v are what the vector fixes.
    body = signed.raw.sub(/\A0xf86[a-c]/, "")
    assert body.start_with?("098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025") ||
           body.start_with?("098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008026"), signed.raw
  end

  test "contract creation address" do
    assert_equal "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d",
                 Chain::Transaction.contract_address("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", 0)
  end

  test "ABI encodes a dynamic array of static tuples" do
    p = [{ "type" => "tuple[]", "components" => [{ "name" => "a", "type" => "uint8" }, { "name" => "b", "type" => "bytes32" }] }]
    enc = Chain::Abi.encode(p, [[{ "a" => 1, "b" => "0x" + "ab" * 32 }, { "a" => 2, "b" => "0x" + "cd" * 32 }]]).unpack1("H*")
    words = enc.scan(/.{64}/)
    assert_equal 6, words.size
    assert_equal 32, words[0].to_i(16)   # offset
    assert_equal 2, words[1].to_i(16)    # length
    assert_equal 1, words[2].to_i(16)
    assert_equal "ab" * 32, words[3]
    assert_raises(ArgumentError) { Chain::Abi.encode([{ "type" => "uint8" }], [256]) }
  end
end
