# W8 bots: anomaly detection on money flows, OFF the hot path (FinancialOpsJob "flow_anomaly",
# every 30 s; a cursor per stream so each transfer / payment is read once).
#
#   per user      EWMA mean + variance of transfer amounts        -> z >= 4 on a big amount = "amount_anomaly"
#   per merchant  EWMA of payment-attempt amounts and of attempts  -> a 10-min burst far above normal
#                 per 10-minute bucket                                = "merchant_volume_anomaly" (card testing, link abuse)
#   mules (last hour, SQL over transfers)
#     fan-in   >= 4 different senders pay one wallet AND it sends >= half of it on   = "mule_fan_in" (pass-through)
#     fan-out  one sender pays >= 5 payees it never paid before                     = "mule_fan_out" (dispersal)
# Alerts go through RiskEngine.flag (RiskAlert; high severity opens / joins a RiskCase).
#
# EWMA (alpha 0.2, the first points weighted 1/n so a new account warms up quickly) is what card
# networks' velocity models and Stripe Radar-style rules use as "normal for THIS customer".
# The statistics are floats on purpose: they are never money and never posted.
module FlowAnomaly
  ALPHA = 0.2
  MIN_N = 5
  Z_ALERT = 4.0
  MIN_ALERT_AMOUNT = 5_000_00
  BUCKET = 600                   # seconds (count metrics)
  MIN_BURST = 20
  FAN_IN_SENDERS = 4
  FAN_OUT_PAYEES = 5
  WINDOW = 1.hour
  SYNTHETIC = "%@bench.test"
  SETTLE = 3.seconds             # ids commit out of order: read only rows older than this, so none is skipped     # k6 load-test users pay each other at random: not people

  module_function

  MAX_BACKLOG = 50_000            # further behind than this (outage, load test) -> skip ahead: stale rows say nothing now
  LOCK_KEY = 7_301

  # One runner at a time across all job workers (xact advisory lock: PgBouncer-safe); a second
  # concurrent run returns 0 at once instead of racing on the same EWMA rows.
  def run!(limit: 5_000)
    ActiveRecord::Base.transaction do
      got = ActiveRecord::Base.uncached { ActiveRecord::Base.connection.select_value("SELECT pg_try_advisory_xact_lock(#{LOCK_KEY})") }
      next 0 unless got
      process_transfers(limit) + process_payment_attempts(limit) + detect_mules!
    end
  end

  # ---- EWMA state ----
  def update!(stat, x)
    a = [ALPHA, 1.0 / (stat.n + 1)].max
    diff = x - stat.mean
    incr = a * diff
    stat.mean += incr
    stat.var = (1 - a) * (stat.var + diff * incr)
    stat.n += 1
  end

  def z(stat, x)
    return 0.0 if stat.n < MIN_N
    sd = Math.sqrt(stat.var)
    sd < 1e-9 ? (x > stat.mean * 1.5 ? Float::INFINITY : 0.0) : (x - stat.mean) / sd
  end

  def stat_for(type, id, metric) = FlowStat.find_or_initialize_by(subject_type: type, subject_id: id, metric:)

  # A new cursor starts at the stream's end (history is not "anomalous now"); a cursor that fell
  # MAX_BACKLOG behind jumps ahead (logged) so detection stays near real time.
  def cursor(name, model)
    cur = FlowCursor.find_by(name:) || FlowCursor.create!(name:, last_id: [model.maximum(:id).to_i - 1_000, 0].max)
    top = model.maximum(:id).to_i
    if top - cur.last_id > MAX_BACKLOG
      Rails.logger.warn("[flow-anomaly] #{name}: #{top - cur.last_id} rows behind, skipping to #{top - 1_000}")
      cur.update!(last_id: top - 1_000, updated_at: Time.current)
    end
    cur
  end

  def process_transfers(limit)
    cur = cursor("transfers", Transfer)
    rows = Transfer.where("id > ?", cur.last_id).where(status: "completed").where("created_at < ?", SETTLE.ago).order(:id).limit(limit)
                   .pluck(:id, :sender_id, :amount_minor)
    return 0 if rows.empty?
    rows.group_by { _1[1] }.each do |sender_id, txs|
      stat = stat_for("user", sender_id, "amount")
      txs.each do |id, _, amount|
        if amount >= MIN_ALERT_AMOUNT && (zz = z(stat, amount)) >= Z_ALERT
          alert_once(User.find(sender_id), "amount_anomaly", "medium",
                     "transfer #{Books.fmt(amount)} is #{zz.finite? ? zz.round(1) : 'inf'} sd above this user's normal (#{Books.fmt(stat.mean.round)})",
                     transfer_id: id)
        end
        update!(stat, amount.to_f)
      end
      stat.save!
    end
    cur.update!(last_id: rows.last[0], updated_at: Time.current)
    rows.size
  end

  def process_payment_attempts(limit)
    cur = cursor("payment_intents", PaymentIntent)
    rows = PaymentIntent.where("id > ?", cur.last_id).where("created_at < ?", SETTLE.ago).order(:id).limit(limit).pluck(:id, :merchant_id, :amount_minor, :created_at)
    return 0 if rows.empty?
    rows.group_by { _1[1] }.each do |merchant_id, pis|
      amount = stat_for("merchant", merchant_id, "amount")
      count = stat_for("merchant", merchant_id, "count_10m")
      pis.each do |_id, _, amt, at|
        update!(amount, amt.to_f)
        b = at.to_i / BUCKET
        if count.bucket.nil? then count.bucket = b
        elsif b > count.bucket
          update!(count, count.bucket_count.to_f)
          [b - count.bucket - 1, 6].min.times { update!(count, 0.0) }   # quiet buckets in between count as 0
          count.bucket, count.bucket_count = b, 0
        end
        count.bucket_count += 1
        if count.bucket_count >= MIN_BURST && z(count, count.bucket_count) >= Z_ALERT
          m = Merchant.find(merchant_id)
          alert_once(nil, "merchant_volume_anomaly", "high", "#{count.bucket_count} payment attempts in 10 min at #{m.name} (normal #{count.mean.round(1)})",
                     merchant: m, bucket: b)
        end
      end
      amount.save!
      count.save!
    end
    cur.update!(last_id: rows.last[0], updated_at: Time.current)
    rows.size
  end

  # ---- mule patterns over the last hour ----
  def detect_mules!(now: Time.current)
    since = now - WINDOW
    found = 0
    fan_in = Transfer.find_by_sql([<<~SQL, since, since, FAN_IN_SENDERS, SYNTHETIC])
      WITH inn AS (SELECT recipient_id AS uid, COUNT(DISTINCT sender_id) AS senders, SUM(amount_minor) AS got
                     FROM transfers WHERE status = 'completed' AND created_at > ? GROUP BY recipient_id),
           out AS (SELECT sender_id AS uid, SUM(amount_minor) AS sent FROM transfers WHERE status = 'completed' AND created_at > ? GROUP BY sender_id)
      SELECT inn.uid, inn.senders, inn.got, COALESCE(out.sent, 0) AS sent
        FROM inn LEFT JOIN out ON out.uid = inn.uid JOIN users u ON u.id = inn.uid
       WHERE inn.senders >= ? AND u.email_address NOT LIKE ?
    SQL
    fan_in.each do |r|
      next unless r.sent.to_i * 2 >= r.got.to_i
      found += 1 if alert_once(User.find(r.uid), "mule_fan_in", "high",
                               "#{r.senders} senders paid in #{Books.fmt(r.got)} and #{Books.fmt(r.sent)} went straight out within 1 h",
                               senders: r.senders, received_minor: r.got.to_i, sent_minor: r.sent.to_i)
    end
    fan_out = Transfer.find_by_sql([<<~SQL, since, FAN_OUT_PAYEES, SYNTHETIC])
      SELECT t.sender_id AS uid, COUNT(DISTINCT t.recipient_id) AS payees, SUM(t.amount_minor) AS sent
        FROM transfers t JOIN users u ON u.id = t.sender_id
       WHERE t.status = 'completed' AND t.created_at > ?
         AND NOT EXISTS (SELECT 1 FROM transfers p WHERE p.sender_id = t.sender_id AND p.recipient_id = t.recipient_id
                                                   AND p.status = 'completed' AND p.created_at <= t.created_at - interval '1 hour')
       GROUP BY t.sender_id
      HAVING COUNT(DISTINCT t.recipient_id) >= ? AND MIN(u.email_address) NOT LIKE ?
    SQL
    fan_out.each do |r|
      found += 1 if alert_once(User.find(r.uid), "mule_fan_out", "high", "paid #{r.payees} new payees #{Books.fmt(r.sent)} within 1 h",
                               payees: r.payees, sent_minor: r.sent.to_i)
    end
    found
  end

  # One open alert per (subject, rule) per day.
  def alert_once(user, rule, severity, message, merchant: nil, **details)
    scope = RiskAlert.where(rule:, status: "open").where("created_at > ?", 24.hours.ago)
    scope = user ? scope.where(user:) : scope.where(merchant:)
    return false if scope.exists?
    if user
      RiskEngine.flag(user, rule, severity, :review, message, **details)
    else
      alert = RiskAlert.create!(merchant:, rule:, severity:, decision: "review", details: details.merge(message:))
      RiskCasesService.attach!(alert) if severity == "high"
    end
    StructuredEvents.emit("audit.flow_anomaly", rule:, user_id: user&.id, merchant_id: merchant&.id)
    true
  end
end
