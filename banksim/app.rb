# QasidPay Sandbox Bank — a tiny stand-in for a partner bank / Raast participant.
# It behaves like a real, slightly unreliable bank so we can prove our gateway
# survives the real world:
#   * callbacks arrive late (0.2 – 1.5 s)
#   * callbacks are sometimes sent 2-3 times (duplicates)       DUP_RATE
#   * callbacks are sometimes LOST (only the poller / recon finds them) DROP_RATE
#   * transfers ending in 51 paisa fail ("account closed")
#   * POST /v1/payouts honours Idempotency-Key (retries never pay twice)
require "json"
require "openssl"
require "securerandom"
require "net/http"
require "rack"
require_relative "../lib/secure_boot/secrets"   # the bank's own copy of the shared secrets, from the vault

class BankSim
  def initialize
    @mutex = Mutex.new
    @tx = {}            # external_ref => transaction
    @idem = {}          # idempotency key => external_ref
    @chaos = { "dup_rate" => ENV.fetch("DUP_RATE", "0.3").to_f, "drop_rate" => ENV.fetch("DROP_RATE", "0.05").to_f,
               "fail_rate" => 0.0, "delay_max" => 1.5 }
    @callbacks = { sent: 0, duplicates: 0, dropped: 0 }
    secrets = SecureBoot::Secrets
    @secret = secrets["bank_webhook_secret"] || ENV.fetch("BANK_WEBHOOK_SECRET", "whsec_bank_sandbox")
    @api_key = secrets["bank_api_key"] || ENV.fetch("BANK_API_KEY", "bank_sandbox_key")
    @gateway = ENV.fetch("GATEWAY_CALLBACK_URL", "http://web:3000/webhooks/bank")
    # A bank never forgets: state is persisted to a volume and reloaded on boot.
    @store = ENV.fetch("BANK_STATE_FILE", "/data/bank.json")
    if File.exist?(@store)
      saved = JSON.parse(File.read(@store))
      @tx, @idem = saved.fetch("tx"), saved.fetch("idem")
    end
  end

  def persist!   # caller holds @mutex
    tmp = "#{@store}.tmp"
    File.write(tmp, JSON.generate({ "tx" => @tx, "idem" => @idem }))
    File.rename(tmp, @store)   # atomic replace
  rescue SystemCallError => e
    warn "[banksim] persist failed: #{e.message}"
  end

  def call(env)
    req = Rack::Request.new(env)
    return html if req.get? && req.path == "/"
    return json(200, { ok: true }) if req.path == "/up"
    # A stand-in for a merchant's server, so webhooks have somewhere real to go.
    if req.post? && req.path.start_with?("/hooks/")
      @mutex.synchronize { (@hooks ||= []) << { "at" => Time.now.utc.iso8601, "sig" => env["HTTP_QASIDPAY_SIGNATURE"].to_s[0, 40], "body" => req.body.read[0, 300] }; @hooks.shift while @hooks.size > 50 }
      return json(200, { received: true })
    end
    return json(401, { error: "unauthorized" }) unless env["HTTP_AUTHORIZATION"] == "Bearer #{@api_key}"

    case [req.request_method, req.path]
    in ["POST", "/v1/collections"] then create(req, "inbound")
    in ["POST", "/v1/payouts"]     then create(req, "outbound")
    in ["GET", "/v1/statement"]    then json(200, { transactions: @mutex.synchronize { @tx.values.select { |t| t["mode"] == req.params["mode"] } } })
    in ["GET", %r{\A/v1/transfers/(?<ref>[\w-]+)\z}] then
      t = @mutex.synchronize { @tx[req.path.split("/").last] }
      t ? json(200, t) : json(404, { error: "not_found" })
    # W4 - deterministic simulations (same input -> same answer), magic values for failures
    in ["GET", "/v1/billers"]          then json(200, { billers: BILLERS })
    in ["POST", "/v1/bills/inquiry"]   then bill_inquiry(JSON.parse(req.body.read))
    in ["POST", "/v1/raast/title"]     then raast_title(JSON.parse(req.body.read))
    in ["POST", "/v1/nadra/verisys"]   then nadra(JSON.parse(req.body.read))
    in ["POST", "/v1/nadra/bvs"]       then nadra_bvs(JSON.parse(req.body.read))   # W12 biometric verification
    in ["POST", "/v1/chaos"]
      @chaos.merge!(JSON.parse(req.body.read).slice(*@chaos.keys).transform_values(&:to_f))
      json(200, @chaos)
    else json(404, { error: "no_route" })
    end
  rescue JSON::ParserError, KeyError => e
    json(400, { error: e.message })
  end

  private

  BILLERS = [
    { code: "LESCO", name: "LESCO (Lahore Electric)", category: "electricity" },
    { code: "KE", name: "K-Electric", category: "electricity" },
    { code: "SNGPL", name: "Sui Northern Gas", category: "gas" },
    { code: "SSGC", name: "Sui Southern Gas", category: "gas" },
    { code: "PTCL", name: "PTCL Landline & Broadband", category: "internet" },
    { code: "JAZZ", name: "Jazz Mobile Top-up", category: "mobile" },
    { code: "ZONG", name: "Zong Mobile Top-up", category: "mobile" },
    { code: "TELENOR", name: "Telenor Mobile Top-up", category: "mobile" },
    { code: "UFONE", name: "Ufone Mobile Top-up", category: "mobile" }
  ].freeze
  TITLES = ["Ayesha Khan", "Bilal Ahmed", "Fatima Malik", "Hamza Qureshi", "Sana Iqbal", "Usman Tariq", "Zainab Hussain", "Ali Raza"].freeze
  BANKS = { "HABB" => "Habib Bank", "MEZN" => "Meezan Bank", "UNIL" => "United Bank", "SCBL" => "Standard Chartered",
            "ALFH" => "Bank Alfalah", "MUCB" => "MCB Bank", "QASD" => "QasidPay" }.freeze

  def h(str) = OpenSSL::Digest::SHA256.hexdigest(str.to_s).to_i(16)

  # consumer numbers ending 000 -> not found; mobile billers -> open amount (top-up)
  def bill_inquiry(body)
    biller = BILLERS.find { |b| b[:code] == body["biller"].to_s } or return json(404, { found: false, error: "unknown biller" })
    consumer = body["consumer"].to_s
    return json(200, { found: false, error: "no bill found for this consumer number" }) if consumer.end_with?("000")
    return json(200, { found: true, open_amount: true, customer_name: nil }) if biller[:category] == "mobile"
    n = h("#{biller[:code]}:#{consumer}")
    json(200, { found: true, open_amount: false, customer_name: TITLES[n % TITLES.size], amount: (n % 9_000_00) + 500_00,
                due_date: (Time.now.utc + (n % 20 + 3) * 86_400).strftime("%Y-%m-%d"), billing_month: Time.now.utc.strftime("%b %Y") })
  end

  # Raast title fetch: IBAN / alias ending 0000 -> no such account
  def raast_title(body)
    key = body["kind"] == "alias" ? body["alias"].to_s : body["iban"].to_s.delete(" ").upcase
    return json(200, { found: false }) if key.empty? || key.end_with?("0000")
    bank = body["kind"] == "alias" ? BANKS.values[h(key) % BANKS.size] : BANKS.fetch(key[4, 4], "Partner Bank")
    json(200, { found: true, title: TITLES[h(key) % TITLES.size], bank: })
  end

  # NADRA Verisys: CNIC ending 9999 -> not found; a name containing "mismatch" -> low score
  def nadra(body)
    cnic = body["cnic"].to_s.delete("-")
    return json(422, { error: "cnic must be 13 digits" }) unless cnic.match?(/\A\d{13}\z/)
    return json(200, { found: false, ref: "VS#{SecureRandom.hex(4).upcase}" }) if cnic.end_with?("9999")
    score = body["name"].to_s.downcase.include?("mismatch") ? 41 : 92 + h(cnic) % 8
    json(200, { found: true, score:, ref: "VS#{SecureRandom.hex(4).upcase}" })
  end

  # W12 NADRA BVS (biometric verification), deterministic: CNIC ending 9999 -> not_found, ending 8888 ->
  # face_mismatch, a required liveness challenge missing or score < 0.7 -> liveness_failed, else verified.
  # Takes only hashes + the liveness result (the sandbox never needs the pixels).
  def nadra_bvs(body)
    cnic = body["cnic"].to_s.delete("-")
    return json(422, { error: "cnic must be 13 digits" }) unless cnic.match?(/\A\d{13}\z/)
    return json(422, { error: "selfie_sha256 required" }) unless body["selfie_sha256"].to_s.match?(/\A\h{64}\z/)
    live = body["liveness"].is_a?(Hash) ? body["liveness"] : {}
    required, passed = Array(live["required"]).map(&:to_s), Array(live["passed"]).map(&:to_s)
    live_ok = (required - passed).empty? && live["score"].to_f >= 0.7
    ref = "BVS#{h("#{cnic}:#{body['selfie_sha256']}").to_s(36)[0, 10].upcase}"
    verdict, score = if cnic.end_with?("9999") then ["not_found", nil]
                     elsif !live_ok then ["liveness_failed", nil]
                     elsif cnic.end_with?("8888") then ["face_mismatch", 20 + h(body["selfie_sha256"]) % 30]
                     else ["verified", 90 + h("#{cnic}:#{body['selfie_sha256']}") % 10]
                     end
    json(200, { ref:, found: verdict != "not_found", verdict:, match_score: score, liveness: live_ok ? "pass" : "fail" })
  end

  def create(req, direction)
    key = req.get_header("HTTP_IDEMPOTENCY_KEY").to_s
    return json(400, { error: "Idempotency-Key required" }) if key.empty?
    body = JSON.parse(req.body.read)
    tx = @mutex.synchronize do
      if (ref = @idem[key])
        next @tx[ref].merge("idempotent_replay" => true)
      end
      ref = "BNK#{Time.now.strftime('%y%m%d')}#{SecureRandom.hex(5).upcase}"
      @idem[key] = ref
      @tx[ref] = { "external_ref" => ref, "reference" => body.fetch("reference"), "direction" => direction,
                   "amount" => Integer(body.fetch("amount")), "mode" => body.fetch("mode", "live"),
                   "iban" => body["iban"].to_s[-4..], "status" => "processing", "created_at" => Time.now.utc.iso8601 }
      persist!
      @tx[ref]
    end
    settle_later(tx["external_ref"]) unless tx["idempotent_replay"]
    json(202, tx)
  end

  def settle_later(ref)
    Thread.new do
      sleep rand(0.2..@chaos["delay_max"])
      t = @mutex.synchronize do
        tx = @tx[ref]
        failed = tx["amount"] % 100 == 51 || rand < @chaos["fail_rate"]
        tx["status"] = failed ? "failed" : "completed"
        tx["reason"] = "account_closed" if failed
        tx["settled_at"] = Time.now.utc.iso8601
        persist!
        tx.dup
      end
      if rand < @chaos["drop_rate"]
        @mutex.synchronize { @callbacks[:dropped] += 1 }   # the poller / reconciliation must catch this
        next
      end
      copies = rand < @chaos["dup_rate"] ? rand(2..3) : 1
      copies.times do |i|
        sleep rand(0.0..0.3) if i.positive?
        deliver(t)
        @mutex.synchronize { @callbacks[:sent] += 1; @callbacks[:duplicates] += 1 if i.positive? }
      end
    rescue StandardError => e
      warn "[banksim] callback error #{e.class}: #{e.message}"
    end
  end

  def deliver(t)
    payload = JSON.generate({ id: "evt_#{t['external_ref']}_#{t['status']}", type: "transfer.#{t['status']}", data: t })
    ts = Time.now.to_i
    sig = OpenSSL::HMAC.hexdigest("SHA256", @secret, "#{ts}.#{payload}")
    uri = URI(@gateway)
    Net::HTTP.start(uri.host, uri.port, open_timeout: 2, read_timeout: 5) do |h|
      h.post(uri.path, payload, "Content-Type" => "application/json", "X-Bank-Signature" => "t=#{ts},v1=#{sig}")
    end
  rescue StandardError => e
    warn "[banksim] deliver failed: #{e.class}"
  end

  def json(code, obj) = [code, { "content-type" => "application/json" }, [JSON.generate(obj)]]

  def html
    rows = @mutex.synchronize { @tx.values.last(40).reverse }
    stats = @mutex.synchronize { @callbacks.dup }
    tr = rows.map { |t|
      "<tr><td><code>#{t['external_ref']}</code></td><td>#{t['direction']}</td><td>#{t['mode']}</td><td class=num>Rs #{format('%.2f', t['amount'] / 100.0)}</td><td><span class='st #{t['status']}'>#{t['status']}</span></td><td><code>#{t['reference']}</code></td></tr>"
    }.join
    page = <<~HTML
      <!doctype html><html><head><meta charset=utf-8><title>Sandbox Bank</title><meta http-equiv=refresh content=3>
      <style>body{font-family:Inter,system-ui,sans-serif;background:#0b1020;color:#e7eaf3;margin:0;padding:28px}
      h1{font-size:20px;margin:0 0 4px}.sub{color:#8b93ad;margin-bottom:18px}.cards{display:flex;gap:12px;margin-bottom:18px}
      .c{background:#141a2e;border:1px solid #232b45;border-radius:14px;padding:12px 16px;min-width:150px}.c b{display:block;font-size:22px}
      table{width:100%;border-collapse:collapse;background:#141a2e;border-radius:14px;overflow:hidden}td,th{padding:9px 12px;border-bottom:1px solid #232b45;font-size:13px;text-align:left}
      th{color:#8b93ad;font-size:11px;text-transform:uppercase}.num{text-align:right;font-variant-numeric:tabular-nums}
      .st{padding:2px 8px;border-radius:99px;font-size:11px}.completed{background:#123d2c;color:#5fe3a1}.processing{background:#3a3212;color:#f5c94c}.failed{background:#3d1717;color:#ff8a80}
      code{color:#a8b4ff}</style></head><body>
      <h1>🏦 Sandbox Partner Bank</h1><div class=sub>Simulated bank / instant-payment rail for QasidPay · chaos: dup #{(@chaos['dup_rate'] * 100).round}% · drop #{(@chaos['drop_rate'] * 100).round}%</div>
      <div class=cards><div class=c>Transactions<b>#{@tx.size}</b></div><div class=c>Callbacks sent<b>#{stats[:sent]}</b></div>
      <div class=c>Duplicates sent<b>#{stats[:duplicates]}</b></div><div class=c>Callbacks dropped<b>#{stats[:dropped]}</b></div></div>
      <table><tr><th>Bank ref</th><th>Direction</th><th>Mode</th><th class=num>Amount</th><th>Status</th><th>Gateway ref</th></tr>#{tr}</table></body></html>
    HTML
    [200, { "content-type" => "text/html" }, [page]]
  end
end
