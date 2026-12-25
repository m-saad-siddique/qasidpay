# Shared by the public explorer (ChainController) and the ops one (Ops::ChainController).
module ChainExplorer
  extend ActiveSupport::Concern

  included do
    helper ChainHelper
    rescue_from Chain::Error, with: :chain_down
  end

  private

  def load_overview
    @stats = Chain::Stats.current
    @health = Chain::Health.current
    @blocks = Chain::Block.where(chain_id: Chain.chain_id).order(number: :desc).limit(14).to_a
    @txs = Chain::Tx.where(chain_id: Chain.chain_id).where.not(kind: "test").order(id: :desc).limit(15).to_a
    @contracts = Chain::DeployedContract.where(chain_id: Chain.chain_id).order(:name)
  end

  def chain_down(e)
    @error = e.message
    render "chain/down", status: :service_unavailable
  end
end
