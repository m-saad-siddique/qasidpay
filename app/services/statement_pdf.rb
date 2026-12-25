# A dependency-free PDF writer for account statements (PDF 1.4, built-in Helvetica,
# WinAnsi text). Enough for a real, printable, multi-page statement without adding a
# gem to the supply chain.
class StatementPdf
  PAGE_W, PAGE_H = 595, 842   # A4 in points
  MARGIN = 40
  LINE = 14

  def self.render(title:, subtitle:, columns:, rows:, summary: [])
    out = +"".b
    new(title:, subtitle:, columns:, summary:).each_chunk(rows, rows.size) { out << _1 }
    out
  end

  def initialize(title:, subtitle:, columns:, summary: [])
    @title, @subtitle, @columns, @summary = title, subtitle, columns, summary
  end

  def self.per_page = ((PAGE_H - 2 * MARGIN - 110) / LINE)

  # W6: streaming writer with bounded memory. `rows` is any Enumerable (e.g. a lazy
  # batch reader) with exactly `total` rows; the page count is known from `total`, so the
  # page tree is written first and then one page at a time (object offsets are counted as
  # bytes go out; the xref table comes last). Memory = one page, whatever the row count.
  def each_chunk(rows, total)
    pages = [(total + self.class.per_page - 1) / self.class.per_page, 1].max
    @offset = 0
    @offsets = []
    emit = ->(bytes) { b = bytes.b; @offset += b.bytesize; yield b }
    emit.("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".b)
    kids = pages.times.map { |i| "#{5 + i * 2} 0 R" }.join(" ")
    obj(emit, "<< /Type /Catalog /Pages 2 0 R >>")
    obj(emit, "<< /Type /Pages /Kids [#{kids}] /Count #{pages} >>")
    obj(emit, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    obj(emit, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    page_no = 0
    flush = lambda do |chunk|
      content = page(chunk, page_no, pages)
      obj(emit, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 #{PAGE_W} #{PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents #{6 + page_no * 2} 0 R >>")
      obj(emit, "<< /Length #{content.bytesize} >>\nstream\n#{content}\nendstream")
      page_no += 1
    end
    buf = []
    rows.each do |r|
      buf << r
      next unless buf.size == self.class.per_page && page_no < pages - 1
      flush.(buf)
      buf = []
    end
    flush.(buf)                            # last page
    flush.([]) while page_no < pages       # fewer rows than counted: keep the page tree valid
    xref = @offset
    tail = +"xref\n0 #{@offsets.size + 1}\n0000000000 65535 f \n"
    @offsets.each { |o| tail << format("%010d 00000 n \n", o) }
    tail << "trailer\n<< /Size #{@offsets.size + 1} /Root 1 0 R >>\nstartxref\n#{xref}\n%%EOF\n"
    emit.(tail)
  end

  private

  def obj(emit, body)
    @offsets << @offset
    emit.("#{@offsets.size} 0 obj\n#{body}\nendobj\n")
  end

  def page(rows, i, count)
    ops = []
    y = PAGE_H - MARGIN
    ops << text(MARGIN, y - 10, @title, 16, bold: true)
    ops << text(MARGIN, y - 28, @subtitle, 9)
    ops << text(PAGE_W - MARGIN - 60, y - 10, "Page #{i + 1}/#{count}", 8)
    y -= 50
    if i.zero?
      @summary.each { |k, v| ops << text(MARGIN, y, "#{k}: #{v}", 9, bold: true); y -= LINE }
      y -= 6
    end
    x = MARGIN
    @columns.each { |c| ops << text(x, y, c[:title], 8, bold: true); x += c[:width] }
    y -= 4
    ops << "0.6 w #{MARGIN} #{y} m #{PAGE_W - MARGIN} #{y} l S"
    y -= LINE
    rows.each do |r|
      x = MARGIN
      @columns.each_with_index do |c, ci|
        s = r[ci].to_s
        max = (c[:width] / 4.6).floor
        s = "#{s[0, max - 1]}…" if s.length > max
        tx = c[:align] == :right ? x + c[:width] - 8 - s.length * 4.4 : x
        ops << text(tx, y, s, 8)
        x += c[:width]
      end
      y -= LINE
    end
    ops << text(MARGIN, MARGIN - 10, "QasidPay sandbox statement · generated #{Time.current.strftime('%Y-%m-%d %H:%M %Z')} · every line is a sealed ledger posting", 7)
    ops.join("\n").b
  end

  def text(x, y, s, size, bold: false)
    "BT /#{bold ? 'F2' : 'F1'} #{size} Tf #{x.round(1)} #{y.round(1)} Td (#{escape(s)}) Tj ET"
  end

  def escape(s)
    s.to_s.encode("Windows-1252", invalid: :replace, undef: :replace, replace: "?").force_encoding("BINARY")
     .gsub(/[\\()]/) { "\\#{_1}" }.gsub(/[\r\n]/, " ")
  end
end
