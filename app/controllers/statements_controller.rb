require "csv"
# One-tap statement download straight from the ledger: CSV (whole history) or a monthly PDF.
#
# W6: both are STREAMED with bounded memory. Postings are read in keyset batches
# (`id > last ORDER BY id LIMIT 2000`, index postings(account_id, id)) with `pluck` (no
# Active Record objects), and each batch is written to the socket before the next one is
# read. The upper bound `upto` is taken once at the start, so a statement is a consistent
# cut even while new payments land. Before: every posting + its journal entry was loaded
# into memory (155,646 postings: +792 MB peak RSS, 5.5 s); see docs/evidence/W6-statement-stream.txt.
class StatementsController < ApplicationController
  BATCH = 2_000
  COLS = %w[postings.id postings.created_at postings.direction postings.amount_minor
            journal_entries.reference journal_entries.kind journal_entries.description journal_entries.entry_hash].freeze

  def show
    wallet = current_user.wallet(current_mode)
    params[:format] == "pdf" ? stream_pdf(wallet) : stream_csv(wallet)
  end

  private

  def stream_csv(w)
    upto = w.postings.maximum(:id).to_i
    stream_headers("text/csv", "qasidpay-statement-#{Date.current}.csv")
    self.response_body = Enumerator.new do |out|
      out << CSV.generate_line(%w[date reference type description debit_rs credit_rs balance_rs entry_hash])
      running = 0
      each_batch(w, upto) do |rows|
        buf = +""
        rows.each do |_id, at, dir, amt, ref, kind, desc, hash|
          delta = w.delta_for(dir, amt)
          running += delta
          buf << CSV.generate_line([at.iso8601, safe(ref), safe(kind), safe(desc),
                                    (delta.negative? ? format("%.2f", -delta / 100.0) : ""), (delta.positive? ? format("%.2f", delta / 100.0) : ""),
                                    format("%.2f", running / 100.0), hash])
        end
        out << buf
      end
    end
  end

  # W4: monthly PDF (opening + closing balance, every line), no extra gem.
  # The totals come from ONE aggregate query, so the PDF writer knows the page count
  # before the first line and can stream page by page (StatementPdf#each_chunk).
  def stream_pdf(w)
    month = (Date.strptime(params[:month].to_s, "%Y-%m") rescue Date.current).beginning_of_month
    range = month.beginning_of_day..month.end_of_month.end_of_day
    upto = w.postings.maximum(:id).to_i
    sign = w.debit_normal? ? "" : "-"   # delta = +amount for the account's normal side
    delta_sql = "(CASE WHEN direction = 'debit' THEN #{sign}amount_minor ELSE -(#{sign}amount_minor) END)"
    opening, money_in, money_out, count, first_id = Posting.where(account_id: w.id).where(id: ..upto).pick(
      Arel.sql(Posting.sanitize_sql_array(["COALESCE(SUM(#{delta_sql}) FILTER (WHERE created_at < ?), 0)", range.begin])),
      Arel.sql(Posting.sanitize_sql_array(["COALESCE(SUM(#{delta_sql}) FILTER (WHERE created_at BETWEEN ? AND ? AND #{delta_sql} > 0), 0)", range.begin, range.end])),
      Arel.sql(Posting.sanitize_sql_array(["COALESCE(-SUM(#{delta_sql}) FILTER (WHERE created_at BETWEEN ? AND ? AND #{delta_sql} < 0), 0)", range.begin, range.end])),
      Arel.sql(Posting.sanitize_sql_array(["COUNT(*) FILTER (WHERE created_at BETWEEN ? AND ?)", range.begin, range.end])),
      Arel.sql(Posting.sanitize_sql_array(["MIN(id) FILTER (WHERE created_at BETWEEN ? AND ?)", range.begin, range.end])))
    opening, money_in, money_out = opening.to_i, money_in.to_i, money_out.to_i
    closing = opening + money_in - money_out
    pdf = StatementPdf.new(title: "QasidPay statement · #{month.strftime('%B %Y')}",
      subtitle: "#{current_user.full_name} · @#{current_user.handle} · #{current_mode == 'test' ? 'SANDBOX' : 'e-money wallet'}",
      columns: [["Date", 50], ["Description", 230], ["Out", 75], ["In", 75], ["Balance", 85]].map { |t, wd| { title: t, width: wd } },
      summary: [["Opening balance", Books.fmt(opening)], ["Money in", Books.fmt(money_in)],
                ["Money out", Books.fmt(money_out)], ["Closing balance", Books.fmt(closing)]])
    lines = Enumerator.new do |y|
      running = opening
      each_batch(w, upto, from: first_id.to_i - 1, range:) do |rows|
        rows.each do |_id, at, dir, amt, _ref, _kind, desc, _hash|
          delta = w.delta_for(dir, amt)
          running += delta
          y << [at.in_time_zone.strftime("%d %b"), desc.to_s[0, 48], (delta.negative? ? Books.fmt(-delta) : ""),
                (delta.positive? ? Books.fmt(delta) : ""), Books.fmt(running)]
        end
      end
    end
    AuditLog.record!("statement.downloaded", subject: month.strftime("%Y-%m"), format: "pdf")
    stream_headers("application/pdf", "qasidpay-statement-#{month.strftime('%Y-%m')}.pdf")
    self.response_body = Enumerator.new { |out| pdf.each_chunk(lines, count.to_i) { out << _1 } }
  end

  # Keyset pagination over one account's postings, oldest first, never past `upto`.
  def each_batch(w, upto, from: 0, range: nil)
    return if range && from.negative?   # no posting in that month
    last = from
    loop do
      scope = Posting.joins(:journal_entry).where(account_id: w.id).where("postings.id > ? AND postings.id <= ?", last, upto)
      scope = scope.where(created_at: range) if range
      rows = scope.order("postings.id").limit(batch_size).pluck(*COLS.map { Arel.sql(_1) })
      break if rows.empty?
      yield rows
      break if rows.size < batch_size
      last = rows.last[0]
    end
  end

  def batch_size = BATCH

  def stream_headers(type, filename)
    headers["Content-Type"] = type
    headers["Content-Disposition"] = ActionDispatch::Http::ContentDisposition.format(disposition: "attachment", filename:)
    headers["Cache-Control"] = "private, no-store"
    headers["X-Accel-Buffering"] = "no"   # tell proxies not to buffer the stream
    headers.delete("Content-Length")
  end

  # CSV injection guard (OWASP): a cell starting with = + - @ TAB or CR would run as a
  # formula in Excel/Sheets, so it is prefixed with a quote.
  # CSV/formula injection (OWASP): a cell a spreadsheet would run as a formula gets a leading
  # apostrophe. W8 appsec: also when the formula hides behind leading spaces/quotes or uses
  # full-width/other sign characters some spreadsheets accept (" =1+1", "\"=cmd", "＝", "|").
  FORMULA = /\A[\s"']*[=+\-@\t\r\n|%＝＋－＠]/
  def safe(s) = s.to_s.match?(FORMULA) ? "'#{s}" : s.to_s
end
