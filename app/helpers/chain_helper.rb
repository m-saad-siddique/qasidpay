module ChainHelper
  def hex_short(h, head = 8, tail = 6) = h.blank? ? "—" : "#{h[0, head + 2]}…#{h[-tail..]}"

  def ms_label(ms)
    return "—" if ms.nil?
    ms < 1000 ? "#{ms} ms" : format("%.2f s", ms / 1000.0)
  end

  def chain_kind_badge(kind, items = 1)
    label, cls = case kind
                 when "anchor" then [safe_join([icon("anchor", cls: "sm"), "Ledger anchor"]), "anchor"]
                 when "settlement" then [safe_join([icon("bolt", cls: "sm"), "Settlement ×#{items}"]), "settle"]
                 when "deploy" then [safe_join([icon("code", cls: "sm"), "Contract deploy"]), "deploy"]
                 else [kind.to_s.humanize, "other"]
                 end
    tag.span(label, class: "cx-kind #{cls}")
  end

  def chain_status_badge(status)
    cls = { "confirmed" => "ok", "sent" => "warn", "signed" => "warn", "queued" => "warn", "reverted" => "bad", "failed" => "bad" }.fetch(status.to_s, "info")
    tag.span(class: "badge #{cls}") { tag.span(class: "dot") + " " + (status == "confirmed" ? "Final" : status.to_s.humanize) }
  end

  def validator_name(address, nodes)
    nodes.find { |n| n["address"].to_s.casecmp?(address.to_s) }&.dig("name") || hex_short(address, 4, 4)
  end

  # Finality bar chart as plain SVG (CSP-safe: attributes + classes, no inline style).
  def finality_chart(values, target_ms: 2_000, width: 640, height: 150)
    values = values.compact
    return tag.div("No settlements yet — make a payment to an instant-settlement merchant.", class: "empty") if values.empty?
    top = [values.max, target_ms * 1.25].max.to_f
    pad_b, pad_l = 18, 34
    plot_h = height - pad_b - 6
    bw = (width - pad_l).to_f / [values.size, 20].max
    y = ->(v) { (6 + plot_h - (v / top) * plot_h).round(1) }
    bars = values.each_with_index.map do |v, i|
      tag.rect(x: (pad_l + i * bw + 1).round(1), y: y.(v), width: [bw - 2, 1].max.round(1), height: (plot_h + 6 - y.(v)).round(1),
               class: "fb #{'slow' if v > target_ms}") { tag.title("#{ms_label(v)} payment → on-chain receipt") }
    end
    target = safe_join([tag.line(x1: pad_l, x2: width, y1: y.(target_ms), y2: y.(target_ms), class: "target"),
                        tag.text("2 s target", x: width - 4, y: y.(target_ms) - 4, class: "lbl end")])
    axis = safe_join([0, top / 2, top].map { |v| tag.text(ms_label(v.round), x: pad_l - 4, y: y.(v) + 3, class: "lbl end") })
    tag.svg(safe_join(bars) + target + axis, viewBox: "0 0 #{width} #{height}", class: "finality-chart", role: "img",
            "aria-label": "Settlement finality, last #{values.size} payments")
  end

  # "Settled on QasidChain" badge for a payment (merchant dashboard, receipt).
  def chain_receipt_link(intent)
    return unless intent.settlement_state
    leg = intent.chain_settlements.select { |l| l.kind == "instant" }.max_by(&:id)
    if leg&.status == "confirmed" && leg.chain_tx
      link_to safe_join([icon("blocks", cls: "sm"), "Final on QasidChain · block ##{number_with_delimiter(leg.chain_tx.block_number)} · #{ms_label(leg.finality_ms)}"]),
              chain_tx_path(leg.chain_tx.tx_hash, ref: leg.ref_hash), class: "chain-receipt", data: { turbo_frame: "_top" }
    else
      tag.span(safe_join([icon(intent.settlement_state == "due" ? "bolt" : "blocks", cls: "sm"), intent.settlement_state == "due" ? "settling…" : "writing receipt to QasidChain…"]), class: "chain-receipt pending")
    end
  end
end
