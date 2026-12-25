require "test_helper"

# W8 load: a paused scheduler must not replay every missed tick of a recurring task.
class W8LoadRecurringTest < ActiveSupport::TestCase
  # Solid Queue's own schedule maths (Fugit), without its tables (the test DB has no queue schema).
  class Every5s
    def parsed = Fugit.parse("every 5 seconds")
    def next_time_after(time) = parsed.next_time(time).utc
    def next_time = parsed.next_time.utc
    prepend W8::RecurringNoCatchUp
  end

  test "Solid Queue's recurring tasks carry the guard" do
    assert_includes SolidQueue::RecurringTask.ancestors, W8::RecurringNoCatchUp
  end

  test "the next run after a long pause is the next tick from now, not a replay of the missed ones" do
    task = Every5s.new
    after_pause = task.next_time_after(7.hours.ago)
    assert_operator after_pause, :>=, Time.current - 1, "a 7 h pause would otherwise enqueue ~5,000 runs"
    assert_operator after_pause, :<=, Time.current + 6
    recent = Time.current.change(usec: 0)
    gap = task.next_time_after(recent) - recent
    assert gap.positive? && gap <= 5, "the normal cadence is unchanged (next tick on the 5 s grid, got #{gap}s)"
  end
end
