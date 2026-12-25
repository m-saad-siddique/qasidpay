# OpenAPI 3.1 description of the merchant API (served at /api/v1/openapi.json and
# rendered on /docs). Built from one table of operations so it can't drift far from
# the routes: test/integration/w4_api_test.rb checks every documented path is routed.
module ApiSpec
  module_function

  ID = { type: "string" }.freeze
  MONEY = { type: "integer", description: "minor units (paisa)", minimum: 0 }.freeze

  # [method, path, summary, idempotent?, body params {name => schema}, response schema ref]
  OPS = [
    ["post", "/payment_intents", "Create a payment intent", true, { amount: MONEY, description: ID, capture_method: { enum: %w[automatic manual] },
      application_fee_amount: MONEY, "transfer_data[destination]": ID, receipt_email: ID }, "PaymentIntent"],
    ["get", "/payment_intents", "List payment intents", false, {}, "List"],
    ["get", "/payment_intents/{id}", "Retrieve a payment intent (ETag / If-None-Match)", false, {}, "PaymentIntent"],
    ["post", "/payment_intents/{id}/capture", "Capture an authorized payment (partial allowed)", true, { amount_to_capture: MONEY }, "PaymentIntent"],
    ["post", "/payment_intents/{id}/cancel", "Cancel (voids an authorization)", true, {}, "PaymentIntent"],
    ["post", "/payment_intents/{id}/refund", "Refund", true, { amount: MONEY, reason: { enum: Refund::REASONS }, note: ID }, "Refund"],
    ["get", "/refunds", "List refunds", false, {}, "List"],
    ["get", "/refunds/{id}", "Retrieve a refund (expand[]=payment_intent)", false, {}, "Refund"],
    ["post", "/payment_links", "Create a payment link", true, { description: ID, amount: MONEY, max_uses: { type: "integer" },
      capture_method: { enum: %w[automatic manual] }, expires_at: { type: "integer" } }, "PaymentLink"],
    ["get", "/payment_links", "List payment links", false, {}, "List"],
    ["get", "/payment_links/{id}", "Retrieve a payment link", false, {}, "PaymentLink"],
    ["patch", "/payment_links/{id}", "Deactivate a payment link (active=false)", false, { active: { type: "boolean" } }, "PaymentLink"],
    ["get", "/disputes", "List disputes", false, {}, "List"],
    ["get", "/disputes/{id}", "Retrieve a dispute", false, {}, "Dispute"],
    ["patch", "/disputes/{id}", "Submit evidence", true, Dispute::EVIDENCE_FIELDS.to_h { ["evidence[#{_1}]", ID] }.merge(submit: { type: "boolean" }), "Dispute"],
    ["post", "/disputes/{id}/close", "Accept the dispute", true, {}, "Dispute"],
    ["post", "/accounts", "Create a connected account", true, { name: ID, email: ID, settlement_iban: ID, mcc: ID }, "Account"],
    ["get", "/accounts", "List connected accounts", false, {}, "List"],
    ["get", "/accounts/{id}", "Retrieve a connected account", false, {}, "Account"],
    ["post", "/connect/transfers", "Transfer to a connected account", true, { destination: ID, amount: MONEY, description: ID }, "Transfer"],
    ["get", "/connect/transfers", "List transfers", false, {}, "List"],
    ["post", "/plans", "Create a plan", true, { name: ID, amount: MONEY, interval: { enum: %w[day week month year] }, interval_count: { type: "integer" },
      trial_period_days: { type: "integer" } }, "Plan"],
    ["get", "/plans", "List plans", false, {}, "List"],
    ["get", "/plans/{id}", "Retrieve a plan (+ hosted subscribe_url)", false, {}, "Plan"],
    ["get", "/subscriptions", "List subscriptions", false, {}, "List"],
    ["get", "/subscriptions/{id}", "Retrieve a subscription", false, {}, "Subscription"],
    ["post", "/subscriptions/{id}/cancel", "Cancel now or at period end", true, { at_period_end: { type: "boolean" } }, "Subscription"],
    ["post", "/test_clocks", "Create a test clock (sandbox)", false, { name: ID, frozen_time: { type: "integer" } }, "TestClock"],
    ["get", "/test_clocks/{id}", "Retrieve a test clock", false, {}, "TestClock"],
    ["post", "/test_clocks/{id}/advance", "Advance a test clock (bills due subscriptions)", false, { frozen_time: { type: "integer" } }, "TestClock"],
    ["post", "/invoices", "Create and send an invoice", true, { "lines[][description]": ID, "lines[][amount]": MONEY, due_date: { type: "string", format: "date" },
      customer: ID, customer_email: ID, customer_name: ID, memo: ID }, "Invoice"],
    ["get", "/invoices", "List invoices", false, {}, "List"],
    ["get", "/invoices/{id}", "Retrieve an invoice", false, {}, "Invoice"],
    ["post", "/invoices/{id}/void", "Void an open invoice", true, {}, "Invoice"],
    ["post", "/payouts", "Create a payout", true, { amount: MONEY, method: { enum: %w[standard instant] } }, "Payout"],
    ["get", "/payouts", "List payouts", false, {}, "List"],
    ["get", "/payouts/{id}", "Retrieve a payout", false, {}, "Payout"],
    ["get", "/events", "List events (type, created_gte)", false, {}, "List"],
    ["get", "/events/{id}", "Retrieve an event", false, {}, "Event"],
    ["post", "/events/{id}/replay", "Re-send an event to your webhook endpoints", false, {}, "Event"]
  ].freeze

  # W12: the mobile app API (mobile/docs/PROTOCOL.md). Signed: every call carries QP-Device,
  # QP-Timestamp, QP-Nonce and QP-Signature (QP-SIG-1, ECDSA P-256 by the device's hardware key) and
  # a 5-minute device-bound access token; money-out above the step-up threshold also needs
  # QP-Presence-Signature (biometric-gated key). Unsigned: config, auth/*, device enrollment.
  MOBILE_UNSIGNED = %w[/mobile/config /mobile/auth/password /mobile/auth/passkey/options /mobile/auth/passkey].freeze
  MOBILE_OPS = [
    ["get", "/mobile/config", "App bootstrap: versions, thresholds, attestation mode (public)", false, {}, "Mobile"],
    ["post", "/mobile/auth/password", "Sign in on a new device -> single-use enrollment ticket (TOTP required if enabled)", false, { email: ID, password: ID, otp: ID }, "Mobile"],
    ["post", "/mobile/auth/passkey/options", "Passkey (platform credential) request options", false, {}, "Mobile"],
    ["post", "/mobile/auth/passkey", "Passkey assertion -> enrollment ticket", false, { passkey_state: ID, credential_json: ID }, "Mobile"],
    ["post", "/mobile/devices", "Enroll hardware keys (proofs of possession + key attestation + integrity token)", false,
     { enrollment_token: ID, platform: { enum: %w[android ios] }, device_public_key: ID, presence_public_key: ID, proof: ID, presence_proof: ID }, "Mobile"],
    ["get", "/mobile/devices", "List my enrolled devices", false, {}, "List"],
    ["delete", "/mobile/devices/{id}", "Revoke a device (another device needs presence)", false, {}, "Mobile"],
    ["post", "/mobile/devices/attest", "Fresh Play Integrity / App Attest verdict for this device", false, {}, "Mobile"],
    ["post", "/mobile/token/refresh", "Rotate the refresh token (reuse => family + device revoked)", false, { refresh_token: ID }, "Mobile"],
    ["post", "/mobile/token/revoke", "Sign out this device", false, {}, "Mobile"],
    ["post", "/mobile/signals", "Report integrity signals (root, debugger, emulator, hooks)", false, {}, "Mobile"],
    ["post", "/mobile/push", "Register a push token (fcm, apns, sandbox)", false, { provider: { enum: %w[sandbox fcm apns] }, token: ID }, "Mobile"],
    ["get", "/mobile/push/inbox", "Sandbox push channel: undelivered pushes for this device", false, {}, "List"],
    ["get", "/mobile/home", "Home screen in one call (ETag)", false, {}, "Mobile"],
    ["get", "/mobile/activity", "Wallet activity (keyset: starting_after)", false, {}, "List"],
    ["get", "/mobile/people/lookup", "Exact lookup of a payee by @handle, email or phone (q)", false, {}, "Mobile"],
    ["post", "/mobile/transfers", "Send money (presence above the step-up threshold)", true, { to: ID, amount_minor: MONEY, note: ID }, "Transfer"],
    ["post", "/mobile/qr/resolve", "Resolve a scanned QasidPay QR", false, { payload: ID }, "Mobile"],
    ["post", "/mobile/qr/pay", "Pay a merchant QR", true, { merchant_id: ID, amount_minor: MONEY }, "Mobile"],
    ["get", "/mobile/receive", "My receive QR payload (optional signed amount)", false, {}, "Mobile"],
    ["get", "/mobile/requests", "Money requests: incoming + outgoing", false, {}, "Mobile"],
    ["post", "/mobile/requests", "Request money", false, { amount_minor: MONEY, from: ID, note: ID }, "Mobile"],
    ["post", "/mobile/requests/{id}/pay", "Pay a request", true, {}, "Transfer"],
    ["post", "/mobile/requests/{id}/decline", "Decline a request addressed to me", false, {}, "Mobile"],
    ["get", "/mobile/cards", "My cards", false, {}, "List"],
    ["patch", "/mobile/cards/{id}", "Card controls (raising exposure needs presence)", false, { daily_limit_minor: MONEY, online_enabled: { type: "boolean" },
      atm_enabled: { type: "boolean" }, contactless_enabled: { type: "boolean" } }, "Mobile"],
    ["post", "/mobile/cards/{id}/reveal", "Card number + dynamic CVV (presence always, no-store)", false, {}, "Mobile"],
    ["post", "/mobile/cards/{id}/freeze", "Freeze a card", false, {}, "Mobile"],
    ["post", "/mobile/cards/{id}/unfreeze", "Unfreeze a card (presence)", false, {}, "Mobile"],
    ["get", "/mobile/notifications", "Notifications (ETag)", false, {}, "List"],
    ["post", "/mobile/notifications/read_all", "Mark all read", false, {}, "Mobile"],
    ["get", "/mobile/statements", "Monthly statement summary + lines (month=YYYY-MM)", false, {}, "Mobile"],
    ["get", "/mobile/statements/pdf", "Monthly statement PDF (streamed)", false, {}, "Mobile"],
    ["get", "/mobile/kyc", "KYC status + a liveness session", false, {}, "Mobile"],
    ["post", "/mobile/kyc", "Biometric KYC: identity + selfie/liveness + CNIC (NADRA BVS sandbox, presence)", false, {}, "Mobile"]
  ].freeze

  OBJECTS = %w[PaymentIntent Refund PaymentLink Dispute Account Transfer Plan Subscription TestClock Invoice Payout Event Mobile].freeze

  def document
    {
      openapi: "3.1.0",
      info: { title: "QasidPay API", version: Api::V1::BaseController::LATEST_VERSION,
              description: "Sandbox payment gateway. Amounts are integer minor units (PKR paisa). Send QasidPay-Version to pin a version." },
      servers: [{ url: "/api/v1" }],
      security: [{ bearer: [] }],
      components: {
        securitySchemes: { bearer: { type: "http", scheme: "bearer", description: "sk_test_... or sk_live_... secret key" },
                           mobileSigned: { type: "apiKey", in: "header", name: "QP-Signature",
                                           description: "W12 mobile: Bearer qpat_ access token + QP-Device, QP-Timestamp, QP-Nonce, QP-Signature (QP-SIG-1, ES256 over method/path/body hash/timestamp/nonce/device/token hash); QP-Presence-Signature for step-up. See mobile/docs/PROTOCOL.md" } },
        parameters: {
          IdempotencyKey: { name: "Idempotency-Key", in: "header", required: true, schema: ID, description: "Required on money-moving POSTs; replays return the first answer (24 h)" },
          Version: { name: "QasidPay-Version", in: "header", schema: { enum: Api::V1::BaseController::API_VERSIONS } },
          Limit: { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 100 } },
          StartingAfter: { name: "starting_after", in: "query", schema: ID },
          EndingBefore: { name: "ending_before", in: "query", schema: ID },
          Expand: { name: "expand[]", in: "query", schema: { type: "array", items: ID } }
        },
        schemas: OBJECTS.to_h { [_1, { type: "object", properties: { id: ID, object: ID }, additionalProperties: true }] }.merge(
          "List" => { type: "object", properties: { object: { const: "list" }, data: { type: "array", items: { type: "object" } }, has_more: { type: "boolean" }, url: ID } },
          "Error" => { type: "object", properties: { error: { type: "object", properties: { type: ID, code: ID, message: ID, request_id: ID } } } }
        )
      },
      paths: paths
    }
  end

  def paths
    (OPS + MOBILE_OPS).group_by { _2 }.transform_values do |ops|
      ops.to_h do |verb, path, summary, idem, body, schema|
        params = [{ "$ref" => "#/components/parameters/Version" }]
        params << { "$ref" => "#/components/parameters/IdempotencyKey" } if idem
        params << { name: "id", in: "path", required: true, schema: ID } if path.include?("{id}")
        params += %w[Limit StartingAfter EndingBefore].map { { "$ref" => "#/components/parameters/#{_1}" } } if schema == "List"
        params << { "$ref" => "#/components/parameters/Expand" } if verb == "get"
        op = { summary:, operationId: "#{verb}#{path.gsub(/[{}]/, '').split('/').map(&:camelize).join}", parameters: params,
               responses: { "200" => { description: "OK", content: { "application/json" => { schema: { "$ref" => "#/components/schemas/#{schema}" } } } },
                            "4XX" => { description: "Error", content: { "application/json" => { schema: { "$ref" => "#/components/schemas/Error" } } } } } }
        if path.start_with?("/mobile/")
          op[:security] = MOBILE_UNSIGNED.include?(path) || (path == "/mobile/devices" && verb == "post") ? [] : [{ mobileSigned: [] }]
          op[:tags] = ["mobile"]
        end
        if body.any?
          op[:requestBody] = { content: { "application/x-www-form-urlencoded" => { schema: { type: "object", properties: body } } } }
        end
        [verb, op]
      end
    end
  end
end
