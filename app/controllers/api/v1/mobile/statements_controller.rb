module Api
  module V1
    module Mobile
      # Monthly statement: JSON summary + first 500 lines, or the PDF (streamed, bounded memory).
      class StatementsController < BaseController
        def show
          st = ::Mobile::Statement.new(@user.wallet(@mode), params[:month])
          render json: st.summary.merge(rows: st.rows, truncated: st.count > ::Mobile::Statement::MAX_ROWS,
                                        pdf_path: "/api/v1/mobile/statements/pdf?month=#{st.month.strftime('%Y-%m')}")
        end

        def pdf
          st = ::Mobile::Statement.new(@user.wallet(@mode), params[:month])
          pdf = st.pdf(@user, @mode)
          AuditLog.record!("statement.downloaded", subject: st.month.strftime("%Y-%m"), user: @user, format: "pdf", channel: "mobile")
          headers["Content-Type"] = "application/pdf"
          headers["Content-Disposition"] = ActionDispatch::Http::ContentDisposition.format(disposition: "attachment", filename: "qasidpay-statement-#{st.month.strftime('%Y-%m')}.pdf")
          headers["X-Accel-Buffering"] = "no"
          lines = st.pdf_lines
          self.response_body = Enumerator.new { |out| pdf.each_chunk(lines, st.count) { out << _1 } }
        end
      end
    end
  end
end
