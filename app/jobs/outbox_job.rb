# W3: the outbox sweeper. Scheduled every 5 s (config/recurring.yml) and loops for
# ~5 s itself, polling every 100 ms when idle - so webhooks and live notifications
# leave within ~100 ms, while the database sees a handful of indexed queries per
# second instead of 2-3 job inserts per payment. Never two at once (concurrency limit,
# extra runs are discarded). Works through PgBouncer: row locks + leases only.
class OutboxJob < ApplicationJob
  queue_as :webhooks
  limits_concurrency to: 1, key: "outbox-sweeper", duration: 1.minute, on_conflict: :discard

  RUN_FOR = 4.8   # seconds
  IDLE_SLEEP = 0.1

  def perform(run_for: RUN_FOR)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + run_for
    last_due_scan = 0.0
    loop do
      fanned = Outbox.fan_out!
      pushed = Outbox.push_notifications!
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      if fanned.positive? || now - last_due_scan > 1.0   # new deliveries, or retries whose back-off ended
        last_due_scan = now
        jobs = Outbox.endpoints_due.flat_map do |endpoint_id, n|
          Array.new([n / 20 + 1, Outbox::RUNNERS].min) { WebhookEndpointJob.new(endpoint_id) }   # more runners for a backlog
        end
        ActiveJob.perform_all_later(jobs) if jobs.any?
      end
      break if now >= deadline
      sleep IDLE_SLEEP if fanned.zero? && pushed.zero?
    end
  end
end
