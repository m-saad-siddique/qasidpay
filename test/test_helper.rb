ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"

module Factory
  module_function

  def user(name = "User #{SecureRandom.hex(3)}", tier: 2)
    User.create!(full_name: name, email_address: "#{SecureRandom.hex(5)}@test.pk", password: "correct horse battery", kyc_tier: tier)
  end

  # Fund a wallet the honest way: a bank top-up entry (Dr bank:trust / Cr wallet).
  def fund(user, minor, mode: "live")
    Ledger.post!(kind: "topup", mode:, reference: "seed:#{SecureRandom.uuid}",
                 lines: [Ledger.debit(Account.system!("bank:trust", mode), minor), Ledger.credit(user.wallet(mode), minor)])
  end

  def merchant(fee_bps: 250)
    u = user("Shop Owner")
    u.update!(role: "merchant")
    Merchant.create!(user: u, name: "Chai Corner", fee_bps:)
  end
end

# Tiny stubbing helpers (minitest 6 no longer ships minitest/mock).
module Stubbing
  def stub_singleton(obj, name, impl)
    orig = obj.method(name)
    obj.define_singleton_method(name, &impl)
    yield
  ensure
    obj.define_singleton_method(name, orig)
  end

  def stub_instance(klass, name, impl)
    own = klass.instance_methods(false).include?(name) || klass.private_instance_methods(false).include?(name)
    orig = klass.instance_method(name) if own
    klass.define_method(name, &impl)
    yield
  ensure
    own ? klass.define_method(name, orig) : klass.send(:remove_method, name)
  end
end

class ActiveSupport::TestCase
  include Stubbing
  include Factory
end

# Rack::Attack counters live in a process-wide MemoryStore in ci: reset them per test,
# otherwise sign-ins from earlier tests trip the per-IP login throttle in later ones.
class ActionDispatch::IntegrationTest
  setup { Rack::Attack.reset! }
end
