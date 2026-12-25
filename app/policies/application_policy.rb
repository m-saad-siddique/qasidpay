# W6: authorization policies (Pundit). Controllers call `authorize record, :action?` or
# `policy_scope(Model)`; Biz/Ops base controllers `verify_authorized` after every action,
# so a new action that forgets its check fails loudly in tests. Deny by default.
class ApplicationPolicy
  attr_reader :user, :record

  def initialize(user, record)
    @user, @record = user, record
  end

  %i[index? show? create? new? update? edit? destroy?].each { |m| define_method(m) { false } }

  class Scope
    attr_reader :user, :scope

    def initialize(user, scope)
      @user, @scope = user, scope
    end

    def resolve = scope.none
  end
end
