# W8 load: after the Docker VM was paused for 7 h (host asleep), the Solid Queue scheduler
# replayed EVERY missed tick: it schedules the next run after the PREVIOUS run_at, so
# `every 5 seconds` tasks enqueued ~5,000 runs each, back to back (560/min per task, ready
# backlog 460, jobs + db busy for > 10 min with no traffic). Our recurring jobs are idempotent
# sweepers: one run now does the work of all the missed ones, so missed ticks are skipped (cron's
# behaviour). The same happens after any long stop of the jobs container, a VM migration or a
# stuck scheduler.
module W8
  module RecurringNoCatchUp
    def next_time_after(time)
      t = super
      t < Time.current - 1 ? next_time : t
    end
  end
end

Rails.application.config.after_initialize do
  SolidQueue::RecurringTask.prepend(W8::RecurringNoCatchUp) if defined?(SolidQueue::RecurringTask)
end
