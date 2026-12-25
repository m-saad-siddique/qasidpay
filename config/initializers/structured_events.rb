# W6: Rails.event subscriber (see app/services/structured_events.rb).
Rails.application.config.after_initialize do
  # Only QasidPay's own events: Rails 8.1 also reports framework events (action_controller.*,
  # one pair per request incl. health checks and params) through Rails.event; those stay out.
  unless Rails.env.test?
    Rails.event.subscribe(StructuredEvents::JsonLogSubscriber.new) { |e| e[:name].start_with?(*StructuredEvents::PREFIXES) }
  end
end
