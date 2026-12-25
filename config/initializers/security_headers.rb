# Response headers on every Rails response (Caddy repeats the static ones at the edge).
Rails.application.config.action_dispatch.default_headers.merge!(
  "X-Frame-Options" => "DENY",
  "X-Content-Type-Options" => "nosniff",
  "Referrer-Policy" => "strict-origin-when-cross-origin",
  # camera for QR scanning, passkeys on our own origin only, nothing else
  "Permissions-Policy" => "camera=(self), microphone=(), geolocation=(), payment=(self), usb=(), " \
                          "publickey-credentials-create=(self), publickey-credentials-get=(self)",
  "Cross-Origin-Opener-Policy" => "same-origin",          # no cross-window handles (XS-Leaks, tabnabbing)
  "Cross-Origin-Resource-Policy" => "same-origin",        # our responses can't be embedded by other sites
  "X-Permitted-Cross-Domain-Policies" => "none"
)
