class Budget < ApplicationRecord
  belongs_to :user
  validates :category, inclusion: { in: -> (_) { SpendingAnalytics::CATEGORIES.keys } }
  validates :limit_minor, numericality: { greater_than: 0 }
end
