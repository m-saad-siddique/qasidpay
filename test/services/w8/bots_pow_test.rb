require "test_helper"

# W8 bots: proof-of-work challenges (ProofOfWork) + adaptive difficulty (BotGuard).
class W8BotsPowTest < ActiveSupport::TestCase
  teardown { BotGuard.reset! }   # no counters / IP blocks leak into later tests
  setup { BotGuard.reset! }

  test "a solved challenge verifies once; a replay is refused" do
    ch = ProofOfWork.issue(scope: "login", bits: 8)
    nonce = ProofOfWork.solve(ch, 8)
    assert ProofOfWork.verify(ch, nonce, scope: "login", min_bits: 8).ok
    assert_equal "replayed", ProofOfWork.verify(ch, nonce, scope: "login", min_bits: 8).reason
  end

  test "wrong answer, wrong scope, expired, forged and too-easy challenges are refused" do
    ch = ProofOfWork.issue(scope: "login", bits: 10)
    nonce = ProofOfWork.solve(ch, 10)
    bad = (0..).find { ProofOfWork.leading_zero_bits(OpenSSL::Digest::SHA256.digest("#{ch}:#{_1}")) < 10 }
    assert_equal "wrong_answer", ProofOfWork.verify(ch, bad.to_s, scope: "login", min_bits: 10).reason
    assert_equal "wrong_scope", ProofOfWork.verify(ch, nonce, scope: "signup", min_bits: 10).reason
    assert_equal "too_easy", ProofOfWork.verify(ch, nonce, scope: "login", min_bits: 14).reason   # difficulty rose since it was issued
    assert_equal "expired", ProofOfWork.verify(ch, nonce, scope: "login", min_bits: 10, now: 3.minutes.from_now).reason
    forged = ch.sub(/--.*\z/, "--#{'0' * 64}")
    assert_equal "bad_signature", ProofOfWork.verify(forged, nonce, scope: "login", min_bits: 10).reason
    assert_equal "missing", ProofOfWork.verify(nil, nil, scope: "login", min_bits: 10).reason
  end

  test "leading zero bits are counted exactly" do
    assert_equal 0, ProofOfWork.leading_zero_bits("\x80".b)
    assert_equal 7, ProofOfWork.leading_zero_bits("\x01".b)
    assert_equal 12, ProofOfWork.leading_zero_bits("\x00\x0f".b)
  end

  test "login needs PoW after failures from an IP or for an email, and harder under a global attack" do
    BotGuard.with_enforcement do
      assert_equal 0, BotGuard.login_pow_bits(ip: "1.1.1.1", email: "a@x.pk")
      3.times { BotGuard.login_failed!(ip: "1.1.1.1", email: "z#{_1}@x.pk") }
      assert_equal BotGuard::POW_BASE_BITS, BotGuard.login_pow_bits(ip: "1.1.1.1", email: "new@x.pk")
      assert_equal 0, BotGuard.login_pow_bits(ip: "2.2.2.2", email: "new@x.pk")
      3.times { |i| BotGuard.login_failed!(ip: "9.9.9.#{i}", email: "target@x.pk") }   # distributed against one email
      assert_equal BotGuard::POW_BASE_BITS, BotGuard.login_pow_bits(ip: "3.3.3.3", email: "target@x.pk")
      30.times { |i| BotGuard.login_failed!(ip: "10.0.#{i}.1", email: "spray#{i}@x.pk") }  # botnet: 1 try per IP and email
      assert BotGuard.under_login_attack?
      assert_equal BotGuard::POW_ATTACK_BITS, BotGuard.login_pow_bits(ip: "4.4.4.4", email: "fresh@x.pk")
      assert_equal 1, RiskAlert.where(rule: "credential_stuffing").count, "one SOC alert per attack window, not one per failure"
    end
  end

  test "under-attack mode needs a failure RATIO, not just volume (busy but healthy = no attack)" do
    30.times { |i| BotGuard.login_failed!(ip: "10.1.#{i}.1", email: "u#{i}@x.pk") }
    40.times { BotGuard.login_ok!(ip: "10.2.0.1") }
    refute BotGuard.under_login_attack?
  end

  test "enforcement off (test default) asks for no PoW" do
    5.times { BotGuard.login_failed!(ip: "1.1.1.1", email: "a@x.pk") }
    assert_equal 0, BotGuard.login_pow_bits(ip: "1.1.1.1", email: "a@x.pk")
  end

  test "spent PoW ids are single-use across threads (DB store)" do
    ch = ProofOfWork.issue(scope: "login", bits: 4)
    nonce = ProofOfWork.solve(ch, 4)
    ok = 6.times.map { Thread.new { ProofOfWork.verify(ch, nonce, scope: "login", min_bits: 4).ok } }.map(&:value)
    assert_equal 1, ok.count(true)
  end

  test "a script that keeps posting without a valid PoW raises one SOC alert per IP and window" do
    BotGuard.with_enforcement do
      4.times { BotGuard.pow_refused!(scope: "login", ip: "5.5.5.5") }
      assert_equal 0, RiskAlert.where(rule: "credential_stuffing_ip").count
      8.times { BotGuard.pow_refused!(scope: "login", ip: "5.5.5.5") }
      assert_equal 1, RiskAlert.where(rule: "credential_stuffing_ip").count
      5.times { BotGuard.pow_refused!(scope: "card", ip: "6.6.6.6") }
      assert_equal 1, RiskAlert.where(rule: "bot_pow_refused").count
    end
  end
end
