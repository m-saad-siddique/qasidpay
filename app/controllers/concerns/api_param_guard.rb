# W8 appsec (fuzz, docs/upgrade/W8-parts/appsec.md): strict parameter SHAPES for the JSON API.
#
# The coverage-guided fuzzer (redteam/suites/fuzz.rb) found that a value of the wrong
# shape reached the code as an ActionController::Parameters or an absurd number and
# became an HTTP 500:  amount[x]=1 -> Integer(Parameters) TypeError, starting_after[a]=b ->
# "can't cast Parameters", interval_count=10**30 -> ActiveModel::RangeError,
# frozen_time/created_gte=10**20 -> PG::DatetimeFieldOverflow, a JSON "\u0000" in an invoice
# line -> PG::UntranslatableCharacter (jsonb), email[]=x stored "[#<ActionController::Parameters ...>]".
#
# Rule (the Stripe model): every parameter is a scalar unless it is one of the few
# documented nested ones, and those nest exactly one level. Decimal numbers are refused
# (amounts are integer minor units - a JSON 100.7 would otherwise be truncated to 100).
# Unix timestamps must be plain digits within 1970..2100. Everything is checked BEFORE
# authentication or idempotency, so a malformed request never claims an Idempotency-Key.
module ApiParamGuard
  extend ActiveSupport::Concern

  # name => shape. :hash = one level of scalars; :list = array of scalars;
  # :list_of_hash = array (or index-keyed hash) of one-level hashes of scalars.
  NESTED = { "metadata" => :hash, "transfer_data" => :hash, "evidence" => :hash,
             "lines" => :list_of_hash, "expand" => :list }.freeze
  TIMESTAMPS = %w[expires_at frozen_time created_gte].freeze
  # Integer params are parsed in BASE 10 only. Kernel#Integer (used by the services) reads
  # "0100" as octal 64, "0x64" as 100, "0b11" as 3, "1_000" as 1000: a merchant sending a
  # zero-padded "0100" would have charged 64 paisa (fuzzer: invoice line "00000000100").
  # Only plain decimal digits without leading zeros are accepted (same rule as MinorUnits,
  # which BaseController#check_money_params applies to the top-level amounts); this also
  # covers lines[][amount], counts, limits and timestamps.
  INTEGERS = (%w[amount amount_to_capture application_fee_amount max_uses interval_count trial_period_days limit] + TIMESTAMPS).freeze
  MAX_DIGITS = 18   # fits bigint
  MAX_TIMESTAMP = 4_102_444_800   # 2100-01-01
  RAILS_KEYS = %w[controller action format].freeze

  class Invalid < StandardError; end

  included do
    before_action :guard_param_shapes!, unless: :param_guard_exempt?
    rescue_from ::RangeError, ActiveRecord::RangeError do
      render_error(400, "invalid_request", "a number is out of range", code: "parameter_invalid")
    end
  end

  private

  # W12's mobile/device controllers carry their own (attestation / JWK) shapes.
  def param_guard_exempt? = self.class.name.to_s.match?(/\AApi::V1::(Mobile|Device)/)

  def guard_param_shapes!
    wrapper = (send(:_wrapper_key) if respond_to?(:_wrapper_key, true)).to_s
    params.each_pair do |key, value|
      next if RAILS_KEYS.include?(key) || key == "id"
      next if key == wrapper && request.content_mime_type&.json?   # ParamsWrapper's copy of the JSON body
      check_value!(key, value, NESTED[key])
    end
  rescue Invalid => e
    render_error(400, "invalid_request", e.message, code: "parameter_invalid")
  end

  def check_value!(key, value, shape)
    case shape
    when :hash
      raise Invalid, "#{key} must be an object of strings" unless value.is_a?(ActionController::Parameters)
      value.each_pair { |k, v| scalar!("#{key}[#{k}]", v) }
    when :list
      Array(value.is_a?(ActionController::Parameters) ? value.values : value).each { |v| scalar!("#{key}[]", v) }
    when :list_of_hash
      items = value.is_a?(ActionController::Parameters) ? value.values : Array(value)
      items.each do |item|
        raise Invalid, "#{key}[] must be objects" unless item.is_a?(ActionController::Parameters)
        item.each_pair { |k, v| scalar!("#{key}[][#{k}]", v) }
        decimal!(item, "amount", "#{key}[][amount]")
      end
    else
      scalar!(key, value)
      decimal!(params, key, key) if INTEGERS.include?(key)
      timestamp!(key, params[key]) if TIMESTAMPS.include?(key) && params[key].present?
    end
  end

  def scalar!(key, value)
    case value
    when String
      # Postgres text/jsonb can never hold U+0000 (PG::UntranslatableCharacter -> 500 in jsonb columns)
      raise Invalid, "#{key[0, 60]} must not contain NUL characters" if value.b.include?("\0".b)
    when Integer, true, false, nil then nil
    when Float then raise Invalid, "#{key[0, 60]} must be an integer (amounts are integer minor units)"
    else raise Invalid, "#{key[0, 60]} must be a string or a number, not an object or a list"
    end
  end

  # holder[k] must be an integer in base 10 (or blank, which the action reports as missing)
  def decimal!(holder, k, label)
    v = holder[k]
    return if v.nil? || v == ""
    if v.is_a?(String)
      raise Invalid, "#{label} must be a whole number in base 10 (digits only, no leading zeros)" unless v.match?(/\A-?(?:0|[1-9]\d*)\z/)
      raise Invalid, "#{label} is out of range" if v.delete_prefix("-").size > MAX_DIGITS
    elsif v.is_a?(Integer)
      raise Invalid, "#{label} is out of range" if v.abs >= 10**MAX_DIGITS
    elsif v == true || v == false
      raise Invalid, "#{label} must be a whole number"
    end
  end

  def timestamp!(key, value)
    ok = value.to_s.match?(/\A\d{1,10}\z/) && value.to_i <= MAX_TIMESTAMP
    raise Invalid, "#{key} must be a Unix timestamp (seconds) between 1970 and 2100" unless ok
  end
end
