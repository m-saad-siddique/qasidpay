module Chain
  class DeployedContract < ApplicationRecord
    self.table_name = "chain_contracts"
  end
end
