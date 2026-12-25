---
name: fintech-security-review
description: Security review for QasidPay changes - STRIDE threat model, OWASP Top 10 / ASVS checks, PCI-style data handling, secrets, logging, CSP. Use before merging any feature, especially auth, payments, cards, webhooks or admin/ops screens.
---

# Fintech security review

Run `docker compose --profile tools run --rm ci` first (brakeman must be 0 at -w2).

## STRIDE on the change
- **Spoofing**: who can call it? Session + 2FA state, API key (hashed), user token (signed, expiring), webhook HMAC + timestamp window?
- **Tampering**: can the client change amount/recipient/merchant? Amounts from server state or signed tokens (`SignedAmount`), never from hidden fields alone.
- **Repudiation**: is there an `AuditLog.record!` for sensitive actions (login, money movement, key creation, card reveal)?
- **Information disclosure**: PII encrypted (`encrypts`)? New params in `filter_parameter_logging`? Error messages leak existence of users/accounts?
- **Denial of service**: rate limit (Rack::Attack or `rate_limit`) on the endpoint? Unbounded queries (`limit`)?
- **Elevation of privilege**: scoped queries (`current_user.cards…`, `merchant.payment_intents…`) — never `Model.find(params[:id])` on user data.

## OWASP quick pass
A01 access control (scoping above) · A02 crypto (no custom crypto; SHA-256 for tokens, bcrypt for passwords, AR encryption for PII) · A03 injection (no string SQL; `sanitize_sql_array`) · A04 design (idempotency, state machines) · A05 config (CSP, headers, hosts) · A07 auth (lockout, step-up) · A08 integrity (webhook signatures) · A09 logging (audit, no secrets) · A10 SSRF (webhook URLs: validate scheme/host; block internal ranges in production).

## Output
A table: finding · severity · file:line · fix. Fix criticals before merge.
