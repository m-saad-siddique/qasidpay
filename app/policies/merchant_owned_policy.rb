# Anything that belongs to a merchant (payments, disputes, links, invoices, plans,
# subscriptions, API keys, webhook endpoints, test clocks, connected accounts): only the
# merchant's owner sees or touches it. Scope = the merchant's own rows (no IDOR by id).
class MerchantOwnedPolicy < ApplicationPolicy
  def own? = user&.merchant.present? && record.merchant_id == user.merchant.id
  %i[show? update? destroy? refund? capture? void? respond? accept? cancel? roll? rotate_secret? advance? transfer?].each { |m| define_method(m) { own? } }

  class Scope < ApplicationPolicy::Scope
    def resolve = user&.merchant ? scope.where(merchant_id: user.merchant.id) : scope.none
  end
end
