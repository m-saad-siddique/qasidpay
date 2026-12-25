module Mobile
  # Wallet postings as app activity items (signed amount: + in, - out).
  module ActivityFeed
    module_function

    def balances(user, mode, wallet)
      rows = Account.where(user_id: user.id, mode:, kind: "liability").where("code LIKE ?", "wallet:#{user.id}:#{mode}%").pluck(:code, :currency, :balance_minor)
      by_cur = rows.to_h { |code, cur, bal| [code == wallet.code ? "PKR" : cur, bal] }
      by_cur["PKR"] = wallet.balance_minor
      Books::CURRENCIES.filter_map do |c|
        next unless c == "PKR" || by_cur.key?(c)
        { currency: c, available_minor: by_cur[c].to_i, primary: c == "PKR" }
      end
    end

    def items(wallet, limit:, before: nil)
      scope = wallet.postings.includes(:journal_entry).order(id: :desc)
      scope = scope.where(id: ...before) if before
      scope.limit(limit).map { item(wallet, _1) }
    end

    def item(wallet, p)
      e = p.journal_entry
      delta = wallet.delta_for(p.direction, p.amount_minor)
      { id: p.id.to_s, kind: e.kind, title: e.description.presence || e.kind.to_s.humanize, subtitle: e.reference.to_s.split(":").first.to_s.humanize,
        amount_minor: delta, currency: p.currency, status: "completed", created: p.created_at.to_i }
    end
  end
end
