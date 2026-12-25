Rails.application.routes.draw do
  root "pages#home"
  get "docs" => "pages#docs"

  # QasidChain explorer (public, read-only) - W2
  get "chain" => "chain#index", as: :chain
  get "chain/live" => "chain#live", as: :chain_live
  get "chain/blocks/:number" => "chain#block", as: :chain_block, constraints: { number: /\d{1,12}/ }
  get "chain/tx/:hash" => "chain#tx", as: :chain_tx, constraints: { hash: /0x\h{64}/ }
  get "chain/receipts/:id" => "chain#receipt", as: :chain_receipt, constraints: { id: /pi_[A-Za-z0-9]{10,40}/ }
  get "chain/verify/:mode/:height" => "chain#verify", as: :chain_verify, constraints: { mode: /test|live/, height: /\d{1,12}/ }
  get "up" => "rails/health#show", as: :rails_health_check
  # W6: installable PWA (manifest + a service worker that never caches money pages)
  get "manifest.json" => "rails/pwa#manifest", as: :pwa_manifest, defaults: { format: :json }
  get "service-worker.js" => "rails/pwa#service_worker", as: :pwa_service_worker, defaults: { format: :js }

  resource :session, only: %i[new create destroy]
  resource :registration, only: %i[new create]
  resource :two_factor, only: %i[new create]
  resource :security, only: :show, controller: "security" do
    post :enable_2fa
    delete "mobile_devices/:id" => "security#revoke_mobile_device", as: :mobile_device   # W12
    delete "sessions/:id" => "security#revoke_session", as: :session
    delete :sessions, action: :revoke_other_sessions
  end
  # W1: passkeys (WebAuthn), passkey sign-in, passkey step-up, CSP reports
  resources :passkeys, only: %i[create destroy] do
    post :options, on: :collection
  end
  resource :passkey_session, only: :create do
    post :options
  end
  resource :step_up, only: :create do
    post :options
  end
  post "csp-reports" => "csp_reports#create", as: :csp_reports
  resource :mode, only: :update
  resource :account_closure, only: :create   # W6: close account (+ crypto-shredding after retention)

  resource :wallet, only: :show
  # ---- W5: UI hubs (navigation only, no money logic) ----
  get "move" => "hubs#pay", as: :pay_hub          # Pay hub: send, scan, receive, bank, bills ...
  get "more" => "hubs#more", as: :more            # everything else, grouped
  get "activity" => "activities#show", as: :activity
  get "styleguide" => "styleguides#show", as: :styleguide   # design system (sandbox build)
  get  "to/:handle" => "quick_pays#show", as: :quick_pay
  post "to/:handle" => "quick_pays#create"
  resource :receive, only: :show
  resource :scan, only: %i[show create]
  resources :payment_requests, only: %i[new create show], path: "r" do
    member { post :pay; post :decline }
  end
  resource :card, only: :show do
    post :toggle
    post :simulate
    post :settle_auth
  end
  resource :credit, only: %i[show create]
  resource :statement, only: :show
  get  "m/:id" => "merchant_qrs#show", as: :merchant_qr
  post "m/:id" => "merchant_qrs#create"
  resources :transfers, only: %i[new create show]
  resources :topups, only: %i[new create]
  resources :withdrawals, only: %i[new create]
  get  "pay/:id" => "checkouts#show", as: :checkout
  post "pay/:id" => "checkouts#create"
  post "pay/:id/challenge" => "checkouts#challenge", as: :checkout_challenge   # W4: card 3-D Secure
  post "pay/:id/card" => "guest_card_payments#create", as: :checkout_card       # W8 bots: card number at checkout (card-testing defences)

  # ---- W4: hosted pages (public) ----
  get  "l/:id" => "payment_link_pages#show", as: :payment_link_page, constraints: { id: /plink_[A-Za-z0-9]{8,40}/ }
  post "l/:id" => "payment_link_pages#create", constraints: { id: /plink_[A-Za-z0-9]{8,40}/ }
  get  "i/:token" => "invoice_pages#show", as: :invoice_page, constraints: { token: /[A-Za-z0-9_-]{16,64}/ }
  post "i/:token" => "invoice_pages#create", constraints: { token: /[A-Za-z0-9_-]{16,64}/ }
  get  "s/:plan_id" => "subscribe_pages#show", as: :subscribe_page, constraints: { plan_id: /plan_[A-Za-z0-9]{8,40}/ }
  post "s/:plan_id" => "subscribe_pages#create", constraints: { plan_id: /plan_[A-Za-z0-9]{8,40}/ }

  # ---- W4: wallet ----
  resource :currencies, only: :show do
    post :quote
    post :execute
  end
  resources :beneficiaries, only: %i[index create destroy] do
    post :pay, on: :member
  end
  resources :scheduled_transfers, only: %i[index create] do
    post :cancel, on: :member
  end
  resources :bills, only: %i[index create] do
    post :inquiry, on: :collection
  end
  resources :split_bills, only: %i[new create show]
  resources :pots, only: %i[index create] do
    member { post :deposit; post :withdraw; post :close }
  end
  resource :insights, only: :show
  resources :budgets, only: %i[create destroy]
  resources :notifications, only: :index do
    post :read_all, on: :collection
  end
  resource :kyc, only: %i[show create], controller: "kyc"
  resources :my_subscriptions, only: :index do
    member { post :cancel }
    post "mandates/:mandate_id/revoke" => "my_subscriptions#revoke", as: :revoke_mandate, on: :collection
  end
  resources :payment_disputes, only: :create
  resources :cards_manage, only: %i[create update], controller: "card_controls" do
    member { post :atm; post :close }
  end

  namespace :biz do
    resource :dashboard, only: :show
    resource :pos, only: :show, controller: "pos"
    get "pos/status/:id" => "pos#status", as: :pos_status
    resource :onboarding, only: %i[new create]
    resources :api_keys, only: %i[index create destroy] do
      post :roll, on: :member
      post :signing, on: :member                 # W8 bots: enable HMAC request signing (secret shown once)
      post :require_signing, on: :collection     # W8 bots: every key of this merchant must sign
    end
    resources :webhooks, only: %i[index create destroy] do
      post :rotate_secret, on: :member
    end
    resources :payments, only: :create do
      member { post :refund; post :capture; post :void }
    end
    # W4
    resources :payment_links, only: %i[index create] do
      post :deactivate, on: :member
    end
    resources :disputes, only: %i[index show] do
      member { post :evidence; post :accept }
    end
    resources :connected_accounts, only: %i[index create] do
      post :transfer, on: :member
    end
    resources :plans, only: %i[index create]
    resources :subscriptions, only: :index do
      post :cancel, on: :member
    end
    resources :test_clocks, only: %i[index create] do
      post :advance, on: :member
    end
    resources :invoices, only: %i[index create] do
      post :void, on: :member
    end
    resource :payouts, only: %i[show create update]
  end

  namespace :ops do
    get "alerts" => "alert_feeds#show", as: :alert_feed, defaults: { format: :json }   # W8 bots: SIEM alert feed
    get "chain" => "chain#show", as: :chain        # QasidChain ops explorer (W2)
    post "chain/audit" => "chain#audit", as: :chain_audit
    resource :console, only: :show do
      post :verify
      post :seal
      post :reconcile
      post :settle
    end
    resource :ledger, only: :show
    resource :audit, only: :show
    resource :risk_heatmap, only: :show            # W5: alerts by weekday x hour (lazy frame on the overview)
    resources :approvals, only: %i[index create] do      # maker-checker (four eyes)
      member { post :approve; post :reject }
    end
    resources :merchant_breakers, only: [] do            # W8 layers: reset a tripped circuit breaker (audited)
      post :reset, on: :member
    end
    # W4
    resources :risk_cases, only: %i[index show] do
      member { post :freeze; post :release; post :file_str; post :close; post :note }
    end
    resources :kyc_applications, only: %i[index show] do
      member { post :request_approval; post :reject }
    end
    resources :disputes, only: :index do
      post :resolve, on: :member      # sandbox: play the card network's decision
    end
  end

  namespace :api do
    namespace :v1 do
      post "auth/token" => "tokens#create"
      # ---- W12: mobile app API (signed requests, mobile/docs/PROTOCOL.md) ----
      namespace :mobile do
        get  "config" => "config#show"
        post "auth/password" => "auth#password"
        post "auth/passkey/options" => "auth#passkey_options"
        post "auth/passkey" => "auth#passkey"
        post "devices/attest" => "devices#attest"
        resources :devices, only: %i[index create destroy]
        post "token/refresh" => "tokens#refresh"
        post "token/revoke" => "tokens#revoke"
        post "signals" => "signals#create"
        post "push" => "push#create"
        get  "push/inbox" => "push#inbox"
        get  "home" => "home#show"
        get  "activity" => "activity#index"
        get  "people/lookup" => "people#lookup"
        post "transfers" => "transfers#create"
        post "qr/resolve" => "qr#resolve"
        post "qr/pay" => "qr#pay"
        get  "receive" => "receive#show"
        resources :requests, only: %i[index create] do
          member { post :pay; post :decline }
        end
        resources :cards, only: %i[index update] do
          member { post :reveal; post :freeze; post :unfreeze }
        end
        get  "notifications" => "notifications#index"
        post "notifications/read_all" => "notifications#read_all"
        get  "statements" => "statements#show"
        get  "statements/pdf" => "statements#pdf"
        get  "kyc" => "kyc#show"
        post "kyc" => "kyc#create"
      end
      resource :balance, only: :show
      resources :transfers, only: :create
      resources :payment_intents, only: %i[create show index] do
        member do
          post :confirm
          post :cancel
          post :refund
          post :capture
        end
      end
      # W4 (merchant API, Stripe-shaped; docs at /docs, spec at /api/v1/openapi.json)
      get "openapi.json" => "openapi#show", as: :openapi
      resources :payment_links, only: %i[create show index update]
      resources :refunds, only: %i[index show]
      resources :disputes, only: %i[index show update] do
        post :close, on: :member
      end
      resources :accounts, only: %i[create show index]
      post "connect/transfers" => "connect_transfers#create"
      get  "connect/transfers" => "connect_transfers#index"
      resources :plans, only: %i[create show index]
      resources :subscriptions, only: %i[show index] do
        post :cancel, on: :member
      end
      resources :test_clocks, only: %i[create show] do
        post :advance, on: :member
      end
      resources :invoices, only: %i[create show index] do
        post :void, on: :member
      end
      resources :payouts, only: %i[create show index]
      resources :events, only: %i[index show] do
        post :replay, on: :member
      end
      get "ledger/receipts/:entry_hash" => "ledger#receipt"
    end
  end

  post "webhooks/bank" => "webhooks/banks#create"
end
