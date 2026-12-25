# W12: monthly statement for the app - one aggregate query for the totals (same SQL shape as the web
# StatementsController#stream_pdf) and keyset batches for the lines; the PDF streams page by page.
module Mobile
  class Statement
    MAX_ROWS = 500
    BATCH = 2_000
    attr_reader :wallet, :month, :range, :opening, :money_in, :money_out, :count, :first_id, :upto

    def initialize(wallet, month_param)
      @wallet = wallet
      @month = (Date.strptime(month_param.to_s, "%Y-%m") rescue Date.current).beginning_of_month
      @range = month.beginning_of_day..month.end_of_month.end_of_day
      @upto = wallet.postings.maximum(:id).to_i
      sign = wallet.debit_normal? ? "" : "-"
      d = "(CASE WHEN direction = 'debit' THEN #{sign}amount_minor ELSE -(#{sign}amount_minor) END)"
      q = ->(sql, *a) { Arel.sql(Posting.sanitize_sql_array([sql, *a])) }
      @opening, @money_in, @money_out, @count, @first_id = Posting.where(account_id: wallet.id).where(id: ..upto).pick(
        q.("COALESCE(SUM(#{d}) FILTER (WHERE created_at < ?), 0)", range.begin),
        q.("COALESCE(SUM(#{d}) FILTER (WHERE created_at BETWEEN ? AND ? AND #{d} > 0), 0)", range.begin, range.end),
        q.("COALESCE(-SUM(#{d}) FILTER (WHERE created_at BETWEEN ? AND ? AND #{d} < 0), 0)", range.begin, range.end),
        q.("COUNT(*) FILTER (WHERE created_at BETWEEN ? AND ?)", range.begin, range.end),
        q.("MIN(id) FILTER (WHERE created_at BETWEEN ? AND ?)", range.begin, range.end)).map(&:to_i)
    end

    def closing = opening + money_in - money_out

    def summary
      { month: month.strftime("%Y-%m"), opening_minor: opening, money_in_minor: money_in, money_out_minor: money_out,
        closing_minor: closing, count:, currency: "PKR" }
    end

    # Yields [posting id, time, description, signed delta, running balance], oldest first.
    def each_line(limit: nil)
      return if first_id.zero?
      running, last, n = opening, first_id - 1, 0
      loop do
        rows = Posting.joins(:journal_entry).where(account_id: wallet.id).where("postings.id > ? AND postings.id <= ?", last, upto)
                      .where(created_at: range).order("postings.id").limit(BATCH)
                      .pluck("postings.id", "postings.created_at", "postings.direction", "postings.amount_minor", "journal_entries.description", "journal_entries.kind")
        break if rows.empty?
        rows.each do |id, at, dir, amt, desc, kind|
          delta = wallet.delta_for(dir, amt)
          running += delta
          yield id, at, desc.presence || kind.to_s.humanize, delta, running
          return if limit && (n += 1) >= limit
        end
        break if rows.size < BATCH
        last = rows.last[0]
      end
    end

    def rows(limit: MAX_ROWS)
      out = []
      each_line(limit:) { |id, at, desc, delta, bal| out << { id: id.to_s, date: at.in_time_zone.to_date.iso8601, description: desc.to_s[0, 80], amount_minor: delta, balance_minor: bal } }
      out
    end

    def pdf(user, mode)
      StatementPdf.new(title: "QasidPay statement · #{month.strftime('%B %Y')}",
                       subtitle: "#{user.full_name} · @#{user.handle} · #{mode == 'test' ? 'SANDBOX' : 'e-money wallet'}",
                       columns: [["Date", 50], ["Description", 230], ["Out", 75], ["In", 75], ["Balance", 85]].map { |t, w| { title: t, width: w } },
                       summary: [["Opening balance", Books.fmt(opening)], ["Money in", Books.fmt(money_in)],
                                 ["Money out", Books.fmt(money_out)], ["Closing balance", Books.fmt(closing)]])
    end

    def pdf_lines
      Enumerator.new do |y|
        each_line do |_id, at, desc, delta, bal|
          y << [at.in_time_zone.strftime("%d %b"), desc.to_s[0, 48], (delta.negative? ? Books.fmt(-delta) : ""), (delta.positive? ? Books.fmt(delta) : ""), Books.fmt(bal)]
        end
      end
    end
  end
end
