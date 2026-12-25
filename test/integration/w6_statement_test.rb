require "test_helper"

# W6: statements are streamed in keyset batches (bounded memory) - CSV and monthly PDF.
class W6StatementTest < ActionDispatch::IntegrationTest
  setup do
    @u = user
    fund(@u, 1_000_00)
    Ledger.post!(kind: "topup", mode: "live", reference: "w6:inj:#{SecureRandom.hex(4)}", description: "=HYPERLINK(\"http://evil\")",
                 lines: [Ledger.debit(Account.system!("bank:trust", "live"), 5_00), Ledger.credit(@u.wallet("live"), 5_00)])
    other = user
    5.times { |i| TransfersService.send_money!(sender: @u, recipient_handle: other.email_address, amount_minor: (i + 1) * 10_00, mode: "live") }
    post session_path, params: { email_address: @u.email_address, password: "correct horse battery" }
  end

  test "CSV streams every posting across batches with a correct running balance and the injection guard" do
    stub_instance(StatementsController, :batch_size, -> { 2 }) do   # 7 postings -> 4 batches
      get statement_path(format: :csv)
    end
    assert_response :success
    assert_equal "text/csv", response.media_type
    assert_match "no-store", response.headers["Cache-Control"]   # streaming itself is measured end to end (W6-statement-stream.txt)
    rows = CSV.parse(response.body, headers: true)
    assert_equal 7, rows.size
    assert_equal @u.wallet("live").reload.balance_minor, (rows.to_a.last[6].to_d * 100).to_i
    inj = rows.find { _1["description"].include?("HYPERLINK") }
    assert inj["description"].start_with?("'="), "formula is neutralised"
    assert_equal rows.map { _1["entry_hash"] }.uniq.size, 7
  end

  test "monthly PDF streams pages with valid xref offsets and the right totals" do
    stub_instance(StatementsController, :batch_size, -> { 3 }) do
      get statement_path(format: "pdf", month: Date.current.strftime("%Y-%m"))
    end
    assert_response :success
    pdf = response.body.b
    assert pdf.start_with?("%PDF-1.4")
    xref_at = pdf[/startxref\n(\d+)/, 1].to_i
    offsets = pdf[xref_at..].scan(/^(\d{10}) 00000 n /).flatten.map(&:to_i)
    offsets.each_with_index { |o, i| assert_equal "#{i + 1} 0 obj", pdf[o, "#{i + 1} 0 obj".size], "object #{i + 1} offset" }
    assert_match "Closing balance: #{Books.fmt(@u.wallet('live').reload.balance_minor)}", pdf
    assert_match "Opening balance: Rs 0.00", pdf
  end

  test "StatementPdf splits many rows into pages; the count in the page tree matches" do
    per = StatementPdf.per_page
    pdf = StatementPdf.render(title: "T", subtitle: "S", columns: [{ title: "A", width: 100 }], rows: [["x"]] * (per * 2 + 1))
    assert_match "/Count 3", pdf
    assert_equal 3, pdf.scan("/Type /Page ").size
    assert_match "Page 3/3", pdf
  end
end
