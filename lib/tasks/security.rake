# Key-rotation chores (W1). All run as the DML-only runtime role:
#   docker compose exec web bin/rails qasidpay:encryption:reencrypt
namespace :qasidpay do
  namespace :encryption do
    desc "Re-encrypt every Active Record encrypted attribute with the CURRENT primary key (after bin/vault-init rotate-ar-key)"
    task reencrypt: :environment do
      puts KeyRotation.reencrypt_all!.map { |model, n| "#{model}: #{n} rows" }.join("\n")
    end
  end

  namespace :cards do
    desc "Re-wrap every card's data key under the newest transit KEK version (after bin/vault-init rotate-transit)"
    task rewrap: :environment do
      puts "card data keys re-wrapped: #{KeyRotation.rewrap_cards!}"
    end
  end
end
