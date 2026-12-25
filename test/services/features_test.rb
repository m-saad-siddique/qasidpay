require "test_helper"

class FeaturesTest < ActiveSupport::TestCase
  test "card: authorize holds money, partial capture releases the rest" do
    u = user; fund(u, 1_000_00)
    card = Card.issue!(u, "live")
    assert_equal 0, Card.luhn_digit(card.pan[0..-2]) - card.pan[-1].to_i   # valid Luhn
    auth = CardsService.authorize!(card:, amount_minor: 400_00, merchant_name: "Hotel")
    assert_equal 600_00, u.wallet.reload.balance_minor            # held, not spendable
    CardsService.capture!(auth:, amount_minor: 350_00)
    assert_equal 650_00, u.wallet.reload.balance_minor            # Rs 50 released
    assert_equal 350_00, Account.system!("card:network", "live").reload.balance_minor
    assert_equal 0, Account.system!("card:holds", "live").reload.balance_minor
    CardsService.capture!(auth: auth.reload)                       # idempotent
    assert_equal 650_00, u.wallet.reload.balance_minor
  end

  test "card: frozen and insufficient funds are declined and recorded" do
    u = user; fund(u, 100_00)
    card = Card.issue!(u, "live")
    e = assert_raises(CardsService::Declined) { CardsService.authorize!(card:, amount_minor: 500_00, merchant_name: "X") }
    assert_equal "insufficient_funds", e.message
    card.update!(status: "frozen")
    e = assert_raises(CardsService::Declined) { CardsService.authorize!(card:, amount_minor: 10_00, merchant_name: "X") }
    assert_equal "card_frozen", e.message
    assert_equal 2, card.authorizations.where(status: "declined").count
  end

  test "card: void returns the hold" do
    u = user; fund(u, 300_00)
    auth = CardsService.authorize!(card: Card.issue!(u, "live"), amount_minor: 300_00, merchant_name: "Cinema")
    CardsService.void!(auth:)
    assert_equal 300_00, u.wallet.reload.balance_minor
  end

  test "credit: draw is limited, funded by capital, and keeps safeguarding green" do
    u = user  # tier 2 -> Rs 25,000
    CreditService.draw!(user: u, amount_minor: 20_000_00, mode: "live")
    assert_raises(CreditService::Error) { CreditService.draw!(user: u, amount_minor: 6_000_00, mode: "live") }
    assert_equal 20_000_00, u.wallet.reload.balance_minor
    r = LedgerVerifier.call(mode: "live")
    assert r.checks[:safeguarding], r.problems.inspect
    CreditService.repay!(user: u, amount_minor: 20_000_00, mode: "live")
    assert_equal 0, CreditLine.find_by(user: u).used_minor
  end

  test "request: paid exactly once" do
    a, b = user("Asma"), user("Basit")
    fund(b, 1_000_00)
    req = RequestsService.create!(requester: a, amount_minor: 250_00, mode: "live", payer_handle: b.handle)
    RequestsService.pay!(request: req, payer: b)
    assert_raises(RequestsService::Error) { RequestsService.pay!(request: req.reload, payer: b) }
    assert_equal 750_00, b.wallet.reload.balance_minor
    assert_equal "paid", req.reload.status
  end

  test "signed QR amount cannot be tampered with" do
    token = SignedAmount.sign(500_00, "Lunch")
    assert_equal 500_00, SignedAmount.read(token)["a"]
    assert_nil SignedAmount.read(token.sub(/.\z/) { |c| c == "a" ? "b" : "a" })
  end

  test "handles are generated and resolvable" do
    u = user("Zara Malik")
    assert_match(/\Azara\d+\z/, u.handle)
    assert_equal u, User.find_by_handle_or_contact("@#{u.handle.upcase}")
  end

  test "credit: a double-submitted draw (same form key) borrows once" do
    u = user
    draw = -> { Idempotency.run(scope: "user:#{u.id}", key: "credit-form-key-1", fingerprint: "f") { CreditService.draw!(user: u, amount_minor: 1_000_00, mode: "live"); [201, { "ok" => true }] } }
    first, second = draw.call, draw.call
    assert_equal [201, false, true], [first.status, first.replayed, second.replayed]
    assert_equal 1_000_00, CreditLine.find_by(user: u).used_minor
  end
end
