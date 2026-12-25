module Ops
  # W5: risk alerts of the last 7 days by weekday x 3-hour bucket - one GROUP BY query,
  # loaded lazily into the ops overview (turbo-frame), so the console's budget is untouched.
  # W6: buckets are in the app time zone (Asia/Karachi), like every other chart; timestamps
  # are stored in UTC and converted in SQL.
  class RiskHeatmapsController < BaseController
    def show
      first = Date.current - 6
      local = ActiveRecord::Base.sanitize_sql_array(["(created_at AT TIME ZONE 'UTC' AT TIME ZONE ?)", Time.zone.tzinfo.name])
      counts = RiskAlert.where(created_at: first.beginning_of_day..)
                        .group(Arel.sql("#{local}::date"), Arel.sql("floor(extract(hour from #{local}) / 3)::int"))
                        .count
      @days = (0..6).map { |i| first + i }
      @grid = @days.map { |d| (0..7).map { |b| counts[[d, b]].to_i } }
      @total = counts.values.sum
    end
  end
end
