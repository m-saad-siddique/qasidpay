# W3: postings.txid / balance_checkpoints.txid_horizon are xid8 (64-bit transaction ids,
# see BalanceCheckpoint). Active Record has no xid8 type: map it to String so schema
# loading is quiet. The values are only ever compared inside SQL.
ActiveSupport.on_load(:active_record_postgresqladapter) do
  singleton_class.prepend(Module.new do
    def initialize_type_map(m)
      super
      m.register_type("xid8", ActiveRecord::Type::String.new)
    end
  end)
end
