# W3: which JIT runs the app. RUBY_JIT=yjit (default) | zjit | off.
# Measured on the P2P path (docs/upgrade/W3-performance.md "Runtime"): YJIT is the
# production default; ZJIT (Ruby 4.0's new method-based JIT) is kept switchable so
# the comparison can be re-run on every Ruby upgrade without a rebuild.
case ENV.fetch("RUBY_JIT", "yjit")
when "zjit"
  Rails.application.config.yjit = false
  RubyVM::ZJIT.enable if defined?(RubyVM::ZJIT) && !RubyVM::ZJIT.enabled?
when "off"
  Rails.application.config.yjit = false
end
