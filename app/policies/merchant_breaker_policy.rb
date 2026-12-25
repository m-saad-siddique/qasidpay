# W8 layers: any ops user may reset a merchant circuit breaker (audited; it only lifts a
# merchant-level pause - the book-level money-out freeze needs two people, see MakerChecker).
class MerchantBreakerPolicy < ApplicationPolicy
  def reset? = user&.ops?
end
