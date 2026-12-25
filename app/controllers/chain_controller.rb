# Public, read-only QasidChain explorer. No login; amounts are hidden (only ops
# sees them). Live updates by efficient polling (see chain_poll_controller.js):
# anonymous visitors get no WebSocket (the cable only accepts signed-in users),
# and one cheap "what changed after block N" request every 2 s is CDN/proxy friendly.
class ChainController < ApplicationController
  include ChainExplorer
  allow_unauthenticated_access
  layout -> { authenticated? ? "application" : "marketing" }
  before_action { @ops = authenticated? && current_user.ops? }   # ops see amounts

  def index = load_overview

  # GET /chain/live?after=<block>&tx_after=<id>  -> turbo-stream with only what is new
  def live
    after = params[:after].to_i
    tx_after = params[:tx_after].to_i
    @new_blocks = Chain::Block.where(chain_id: Chain.chain_id).where("number > ?", after).order(:number).last(14)
    @new_txs = Chain::Tx.where(chain_id: Chain.chain_id).where.not(kind: "test").where("id > ?", tx_after).order(:id).last(15)
    @changed_txs = Chain::Tx.where(chain_id: Chain.chain_id).where.not(kind: "test").where("id <= ? AND confirmed_at > ?", tx_after, 4.seconds.ago).to_a
    @stats = Chain::Stats.current
    @health = Chain::Health.current
    render formats: :turbo_stream
  end

  def block
    @block = Chain::Explorer.block(params[:number]) or raise ActionController::RoutingError, "no such block"
    @health = Chain::Health.current
  end

  def tx
    @tx = Chain::Explorer.tx(params[:hash].to_s.downcase) or raise ActionController::RoutingError, "no such transaction"
    @highlight = params[:ref].to_s[/\A\h{64}\z/]
  end

  # Turbo-frame on the payment receipt: settlement status only (no amounts, no customer data).
  def receipt
    intent = PaymentIntent.includes(chain_settlements: :chain_tx).find_by!(public_id: params[:id])
    render partial: "chain/receipt_frame", locals: { intent: }
  end

  # Turbo-frame: recompute a ledger block from its entries and compare with the chain.
  def verify
    @result = Chain::Explorer.verify_anchor(mode: params[:mode].presence_in(Chain::MODES.keys) || "live", height: params[:height].to_i)
    render partial: "chain/verify_result", locals: { r: @result }
  end
end
