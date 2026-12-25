# W6: OpenTelemetry tracing. web, jobs and chain-relayer export OTLP/HTTP to Jaeger
# (compose service "jaeger", UI http://localhost:16686). Off in test and when no endpoint
# is configured. Sampling is parent-based (OTEL_TRACES_SAMPLER*): ~5 % of new traces by
# default, and every request that arrives with a sampled W3C `traceparent` header.
#
# Automatic spans: Rack (one per request), PG (every SQL statement, obfuscated - no values,
# so no PII or amounts in traces), Net::HTTP (bank, webhooks), Active Job.
# The Rails/Active Record instrumentations were measured and left out: they wrap every
# model call and cost ~2x p95 on the 300/s smoke bench (docs/evidence/W6-otel-ab.txt);
# the PG spans already show every round trip.
# Hand-made spans that cross process boundaries WITHOUT a job (Tracing.with_parent):
#   payment confirm (web) -> instant settlement (chain-relayer, woken by NOTIFY)
#   event emitted (web) -> webhook delivery (jobs, outbox sweep)
# The W3C trace context is stored on the row (payment_intents/events.trace_context), the
# consumer continues the same trace - the standard pattern for messaging/outbox systems.
if ENV["OTEL_EXPORTER_OTLP_ENDPOINT"].present? && !Rails.env.test? && !defined?(Rails::Console)
  require "opentelemetry/sdk"
  require "opentelemetry/exporter/otlp"
  require "opentelemetry/instrumentation/rack"
  require "opentelemetry/instrumentation/pg"
  require "opentelemetry/instrumentation/net/http"
  require "opentelemetry/instrumentation/active_job"

  OpenTelemetry.logger = Logger.new($stdout, level: Logger::WARN)
  OpenTelemetry::SDK.configure do |c|
    c.service_name = ENV.fetch("OTEL_SERVICE_NAME", "qasidpay")
    c.resource = OpenTelemetry::SDK::Resources::Resource.create("deployment.environment" => "sandbox")
    c.use "OpenTelemetry::Instrumentation::Rack", untraced_endpoints: ["/up"]
    c.use "OpenTelemetry::Instrumentation::PG", db_statement: :obfuscate
    c.use "OpenTelemetry::Instrumentation::Net::HTTP"
    c.use "OpenTelemetry::Instrumentation::ActiveJob"
  end
  # The Rack span middleware must wrap the whole stack. Gems' railties run before this
  # initializer, so insert it here (the stack is built after all initializers).
  Rails.application.config.middleware.insert_before(0, *OpenTelemetry::Instrumentation::Rack::Instrumentation.instance.middleware_args)
  at_exit { OpenTelemetry.tracer_provider.shutdown(timeout: 2) }
end
