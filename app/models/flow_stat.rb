# W8 bots: EWMA state per (user|merchant, metric) for FlowAnomaly (statistics, never money).
class FlowStat < ApplicationRecord
  # z-score of x against this subject's normal (0 until MIN_N points are known)
  def z_for(x) = FlowAnomaly.z(self, x.to_f)
end
