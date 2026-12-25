module ApplicationHelper
  def rs(minor, sign: false)
    minor = minor.to_i
    s = number_with_delimiter(format("%.2f", minor.abs / 100.0))
    prefix = sign ? (minor.negative? ? "− " : "+ ") : (minor.negative? ? "−" : "")
    "#{prefix}Rs #{s}"
  end

  # W6: compact amount for tight spots (chart centres): Rs 950, Rs 35.9k, Rs 4.2L, Rs 1.3cr.
  def rs_compact(minor)
    r = minor.to_i / 100.0
    a = r.abs
    s = if a >= 1e7 then "#{(a / 1e7).floor(1)}cr" elsif a >= 1e5 then "#{(a / 1e5).floor(1)}L"
        elsif a >= 1e3 then "#{(a / 1e3).floor(1)}k" else a.round.to_s end
    "#{'−' if r.negative?}Rs #{s.sub('.0', '')}"
  end

  def nav_link(label, icon, path)
    link_to "#{icon}  #{label}".html_safe, path, class: ["nav", ("on" if current_page?(path))].compact.join(" ")
  end

  def status_badge(status)
    kind = case status.to_s
           when "succeeded", "completed", "delivered", "paid", "clean", "active", "captured", "verified", "approved", "executed", "enabled", "live", "passkey" then "ok"
           when "pending", "processing", "requires_payment", "paying", "review", "partially_refunded", "held", "open" then "warn"
           when "failed", "blocked", "breaks", "canceled", "declined", "voided", "expired", "frozen", "overdue", "rejected", "disabled", "lost", "high", "critical" then "bad"
           else "info"
           end
    tag.span(class: "badge #{kind}") { tag.span(class: "dot") + " " + status.to_s.humanize }
  end

  # Human wording for one wallet line (a single ledger entry can mean different
  # things to different accounts - e.g. a card capture also returns an unused hold).
  def posting_label(p)
    e = p.journal_entry
    return e.description.sub("Card payment", "Unused card hold returned") if e.kind == "card_capture" && p.direction == "credit"
    e.description
  end

  def short_hash(h) = h.to_s[0, 10] + "…" + h.to_s[-6..].to_s
  def initials(name) = name.to_s.split.first(2).map { _1[0] }.join.upcase
end
