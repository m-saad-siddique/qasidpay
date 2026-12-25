# W6: Rails 8.1 structured events (Rails.event) for the things auditors and on-call ask
# about: money moved, payment state changes, security actions. One JSON line per event on
# the log (stdout in Docker), with the request id, user id and the OpenTelemetry trace id,
# so a log line can be joined to its trace in Jaeger.
#
#   StructuredEvents.emit("ledger.entry_posted", kind:, mode:, reference:, amount_minor:)
#
# Events are emitted AFTER the surrounding transaction commits (never for money that was
# rolled back). No PII in payloads: ids, references, amounts, kinds only.
module StructuredEvents
  PREFIXES = %w[ledger. payment. audit.].freeze   # what the JSON subscriber writes

  module_function

  def emit(name, **payload)
    ActiveRecord.after_all_transactions_commit { Rails.event.notify(name, payload) }
  end

  # Subscriber: the event as one JSON line.
  # Writes to its own stdout logger, independent of RAILS_LOG_LEVEL (warn in Docker): events
  # are the audit-grade stream and must never be filtered out by the app log level.
  class JsonLogSubscriber
    def initialize(io = nil) = @io = io || $stdout.tap { _1.sync = true }

    def emit(event)
      span = defined?(OpenTelemetry) ? OpenTelemetry::Trace.current_span.context : nil
      line = { at: Time.at(0, event[:timestamp], :nanosecond).utc.iso8601(6), event: event[:name], **event[:payload].to_h,
               tags: event[:tags].presence, ctx: event[:context].presence,
               trace_id: (span.hex_trace_id if span&.valid?), span_id: (span.hex_span_id if span&.valid?) }.compact
      json = JSON.generate(line)
      @io.puts(json)
    end
  end
end
