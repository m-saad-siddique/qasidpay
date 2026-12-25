# All card numbers now live under vault envelope encryption (rails qasidpay:cards:envelope
# was run before this). Refuses to run if any legacy PAN is left, so no PAN is ever lost.
class DropCardPanLegacy < ActiveRecord::Migration[8.1]
  def up
    left = select_value("SELECT count(*) FROM cards WHERE pan_legacy IS NOT NULL AND pan_ciphertext IS NULL").to_i
    raise "#{left} cards still have only a legacy PAN - run `bin/rails qasidpay:cards:envelope` first" if left.positive?
    remove_column :cards, :pan_legacy
    change_column_null :cards, :pan_ciphertext, false
    change_column_null :cards, :pan_wrapped_key, false
  end

  def down
    add_column :cards, :pan_legacy, :text
  end
end
