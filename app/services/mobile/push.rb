require "net/http"
require "open3"

# W12: push for the mobile app. No job per notification (W3 rule): `sweep!` runs every 5 s
# (MobilePushJob), reads notifications after a cursor in batches, and writes one
# mobile_push_messages row per (active device x notification) with insert_all + a UNIQUE index, so
# running twice (or two sweepers at once) never pushes twice.
#
# Providers:
#   sandbox  the row IS the delivery: the app polls GET /api/v1/mobile/push/inbox (signed) and shows a
#            local notification. Works with no Google/Apple account.
#   fcm      Firebase Cloud Messaging HTTP v1 (service-account OAuth, vault `fcm_service_account`)
#   apns     Apple Push Notification service, token auth (ES256 JWT; vault `apns_key_p8`, `apns_key_id`, `apns_team_id`)
# Real-provider payloads carry NO personal data: only the notification id and a generic text; the app
# fetches the content over the signed API (data-minimisation; also what banks do on lock screens).
module Mobile
  module Push
    PROVIDERS = %w[sandbox fcm apns].freeze
    BATCH = 1_000
    GENERIC_TITLE = "QasidPay"
    GENERIC_BODY = "You have a new notification"

    module_function

    def sweep!(limit: BATCH, grace: 3.seconds)
      MobilePushMessage.transaction do
        MobilePushMessage.connection.execute("INSERT INTO mobile_push_cursors (name, last_id, updated_at) VALUES ('notifications', 0, now()) ON CONFLICT DO NOTHING")
        cursor = MobilePushMessage.connection.select_value("SELECT last_id FROM mobile_push_cursors WHERE name = 'notifications' FOR UPDATE SKIP LOCKED")
        return 0 if cursor.nil?   # another sweeper holds it right now
        # 3 s grace: a notification whose transaction commits late (lower id) is not skipped by the cursor
        ids = Notification.where("id > ?", cursor).where("created_at < ?", grace.ago).order(:id).limit(limit).pluck(:id, :user_id, :created_at)
        return 0 if ids.empty?
        by_user = ids.group_by { _2 }
        devices = MobileDevice.active.where(user_id: by_user.keys).pluck(:id, :user_id, :push_provider, :created_at)
        now = Time.current
        # a phone only gets what happened after it was enrolled (no back-catalogue on a new device)
        rows = devices.flat_map do |dev_id, user_id, provider, enrolled_at|
          by_user.fetch(user_id).select { _3 >= enrolled_at - 1.second }.map do |nid, _|
            { mobile_device_id: dev_id, notification_id: nid, provider: provider.presence || "sandbox", status: "queued", created_at: now }
          end
        end
        MobilePushMessage.insert_all(rows, unique_by: :index_mobile_push_once) if rows.any?
        MobilePushMessage.connection.update(MobilePushMessage.sanitize_sql_array(
          ["UPDATE mobile_push_cursors SET last_id = ?, updated_at = now() WHERE name = 'notifications'", ids.last.first]))
        rows.size
      end.tap { deliver_real! }
    end

    # Real providers: only when the vault holds their credentials; otherwise the row stays queued and the
    # app still sees it in its inbox (sandbox behaviour), so nothing is ever lost.
    def deliver_real!(limit: 200)
      return 0 unless Fcm.configured? || Apns.configured?
      MobilePushMessage.includes(:mobile_device).where(status: "queued", provider: %w[fcm apns]).order(:id).limit(limit).count do |m|
        provider = m.provider == "fcm" ? Fcm : Apns
        next false unless provider.configured? && m.mobile_device.push_token.present?
        ok, err = provider.send!(m.mobile_device.push_token, payload(m))
        m.update_columns(status: ok ? "sent" : "failed", error: err.to_s[0, 200].presence)
        ok
      end
    end

    def payload(message) = { "notification_id" => message.notification_id.to_s, "title" => GENERIC_TITLE, "body" => GENERIC_BODY }

    # Sandbox inbox for one device: undelivered messages after `after`, marked delivered.
    def inbox!(device, after: 0, limit: 50)
      msgs = device.push_messages.includes(:notification).where("mobile_push_messages.id > ?", after.to_i).order(:id).limit(limit).to_a
      MobilePushMessage.where(id: msgs.select { _1.delivered_at.nil? }.map(&:id)).update_all(delivered_at: Time.current, status: "delivered")
      msgs.map do |m|
        n = m.notification
        { id: m.id, notification_id: n.id, kind: n.kind, title: n.title, body: n.body, created: n.created_at.to_i }
      end
    end

    module Fcm
      module_function

      def account
        raw = SecureBoot::Secrets["fcm_service_account"]
        raw.present? ? JSON.parse(raw) : nil
      rescue JSON::ParserError
        nil
      end

      def configured? = account.present?

      def send!(token, data)
        sa = account
        uri = URI("https://fcm.googleapis.com/v1/projects/#{sa['project_id']}/messages:send")
        msg = { message: { token:, data:, notification: { title: data["title"], body: data["body"] },
                           android: { priority: "high", notification: { visibility: "PRIVATE" } } } }
        req = Net::HTTP::Post.new(uri, "Content-Type" => "application/json", "Authorization" => "Bearer #{oauth(sa)}")
        req.body = JSON.generate(msg)
        res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 3, read_timeout: 5) { _1.request(req) }
        [res.is_a?(Net::HTTPSuccess), (res.code unless res.is_a?(Net::HTTPSuccess))]
      rescue StandardError => e
        [false, e.class.name]
      end

      def oauth(sa)
        now = Time.now.to_i
        jwt = JWT.encode({ iss: sa["client_email"], scope: "https://www.googleapis.com/auth/firebase.messaging", aud: "https://oauth2.googleapis.com/token",
                           iat: now, exp: now + 3600 }, OpenSSL::PKey::RSA.new(sa["private_key"]), "RS256")
        res = Net::HTTP.post_form(URI("https://oauth2.googleapis.com/token"), grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt)
        JSON.parse(res.body).fetch("access_token")
      end
    end

    module Apns
      module_function

      def configured? = %w[apns_key_p8 apns_key_id apns_team_id].all? { SecureBoot::Secrets[_1].present? }
      def topic = ENV.fetch("MOBILE_IOS_BUNDLE_ID", "app.qasidpay.sandbox")
      def host = ENV.fetch("APNS_HOST", "api.sandbox.push.apple.com")

      # Provider token (JWT ES256, kid = key id, iss = team id), valid up to 60 min (Apple refuses older).
      def jwt
        key = OpenSSL::PKey::EC.new(SecureBoot::Secrets["apns_key_p8"])
        JWT.encode({ iss: SecureBoot::Secrets["apns_team_id"], iat: Time.now.to_i }, key, "ES256", { kid: SecureBoot::Secrets["apns_key_id"] })
      end

      def body(data) = { aps: { alert: { title: data["title"], body: data["body"] }, "mutable-content": 1, sound: "default" }, notification_id: data["notification_id"] }

      # APNs speaks HTTP/2 only; Net::HTTP is HTTP/1.1, so this goes through curl's HTTP/2 client.
      def send!(token, data)
        return [false, "bad token"] unless token.to_s.match?(/\A\h{64,200}\z/)
        out, status = Open3.capture2("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--http2", "-X", "POST",
                                     "-H", "authorization: bearer #{jwt}", "-H", "apns-topic: #{topic}", "-H", "apns-push-type: alert",
                                     "-d", JSON.generate(body(data)), "https://#{host}/3/device/#{token}")
        [status.success? && out == "200", (out unless out == "200")]
      rescue StandardError => e
        [false, e.class.name]
      end
    end
  end
end
