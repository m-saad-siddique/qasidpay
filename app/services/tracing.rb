# W6: thin helpers over OpenTelemetry (a no-op when tracing is off, e.g. in tests).
module Tracing
  module_function

  def enabled? = defined?(OpenTelemetry::SDK) && OpenTelemetry.tracer_provider.is_a?(OpenTelemetry::SDK::Trace::TracerProvider)
  def tracer = OpenTelemetry.tracer_provider.tracer("qasidpay", "w6")

  # The current W3C trace context ("00-<trace>-<span>-01") if the current span is sampled.
  def current_context
    return unless enabled?
    span = OpenTelemetry::Trace.current_span
    return unless span.context.valid? && span.context.trace_flags.sampled?
    carrier = {}
    OpenTelemetry.propagation.inject(carrier)
    carrier["traceparent"]
  end

  def in_span(name, attributes: {}, kind: :internal, &blk)
    return yield(nil) unless enabled?
    tracer.in_span(name, attributes: attributes.transform_keys(&:to_s).transform_values { _1.is_a?(Symbol) ? _1.to_s : _1 }, kind:, &blk)
  end

  # Continue a trace started in another process (stored traceparent); new root if none.
  def with_parent(traceparent, name, attributes: {}, kind: :consumer, &blk)
    return yield(nil) unless enabled?
    ctx = traceparent.present? ? OpenTelemetry.propagation.extract({ "traceparent" => traceparent }) : OpenTelemetry::Context.empty
    OpenTelemetry::Context.with_current(ctx) { in_span(name, attributes:, kind:, &blk) }
  end
end
