# Read model for the merchant dashboard tiles (W3). Two aggregate queries instead of
# five full scans of the merchant's payments, cached in Solid Cache.
#
# Freshness: the key carries a 10-second bucket, so tiles are at most 10 s behind
# customer payments (the usual trade-off for dashboard aggregates); actions taken FROM
# the dashboard (refunds) call MerchantStats.expire, which bumps a generation number in
# the key, so the merchant sees them at once. The recent-payments table and the pending
# balance are always read live.
module MerchantStats
  TTL = 10.seconds
  OK = %w[succeeded partially_refunded refunded].freeze

  module_function

  def fetch(merchant, mode)
    Rails.cache.fetch(key(merchant, mode), expires_in: TTL, race_condition_ttl: 2.seconds) { compute(merchant, mode) }
  end

  def expire(merchant, mode) = Rails.cache.write(generation_key(merchant, mode), generation(merchant, mode) + 1)

  def key(merchant, mode) = ["merchant_stats/v2", merchant.id, mode, generation(merchant, mode), Time.current.to_i / TTL.to_i]
  def generation_key(merchant, mode) = ["merchant_stats/gen", merchant.id, mode]
  def generation(merchant, mode) = Rails.cache.read(generation_key(merchant, mode)).to_i

  def compute(merchant, mode)
    day = Time.current.all_day
    scope = merchant.payment_intents.where(mode:)
    gross, count, attempted, succeeded = scope.pick(
      Arel.sql(PaymentIntent.sanitize_sql_array(["COALESCE(SUM(amount_minor) FILTER (WHERE status IN (?) AND succeeded_at BETWEEN ? AND ?), 0)", OK, day.begin, day.end])),
      Arel.sql(PaymentIntent.sanitize_sql_array(["COUNT(*) FILTER (WHERE succeeded_at BETWEEN ? AND ?)", day.begin, day.end])),
      Arel.sql("COUNT(*) FILTER (WHERE status <> 'requires_payment' OR failure_code IS NOT NULL)"),
      Arel.sql(PaymentIntent.sanitize_sql_array(["COUNT(*) FILTER (WHERE status IN (?))", OK])))
    # W6: days are the merchant's business days in the app time zone (Asia/Karachi), not UTC
    # days: timestamps are stored in UTC, so a 02:00 PKT payment (21:00 UTC the day before)
    # used to land on the previous day. Same conversion as SpendingAnalytics.
    local_day = Arel.sql(PaymentIntent.sanitize_sql_array(["(succeeded_at AT TIME ZONE 'UTC' AT TIME ZONE ?)::date", Time.zone.tzinfo.name]))
    series = scope.where(status: OK, succeeded_at: 13.days.ago.beginning_of_day..).group(local_day).sum(:amount_minor)
    { gross_today: gross.to_i, count_today: count.to_i,
      success_rate: attempted.to_i.zero? ? nil : (succeeded * 100.0 / attempted).round(1),
      series: }
  end
end
