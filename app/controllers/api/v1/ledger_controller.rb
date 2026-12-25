module Api
  module V1
    # Public, read-only proof endpoint: anyone with a receipt can check it.
    class LedgerController < BaseController
      def receipt
        entry = JournalEntry.find_by!(entry_hash: params[:entry_hash])
        r = Ledger.receipt_for(entry) or return render_error(409, "not_sealed", "Entry not sealed yet, retry in a few seconds")
        render json: r.merge(valid: Ledger::Merkle.verify_proof(r[:entry_hash], r[:proof], r[:merkle_root]))
      end
    end
  end
end
