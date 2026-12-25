# W8 load (spike drill ld-02): a 15 -> 120 it/s spike at a busy host queued instead of shedding.
# Requests waited in the listen socket for many seconds, clients timed out and retried, the
# retries added to the queue, and latency did not recover for > 150 s after the spike ended.
#
# Admission control (the Heroku / Judoscale "request queue time" model, plus the kernel's
# accept queue): a request that has ALREADY waited longer than its budget is answered at once
# with 503 + Retry-After, before Rack::Attack, Rails, the database or any money code runs.
# Shedding the oldest work keeps the requests we do serve fast, and it drains the backlog in
# milliseconds instead of minutes.
#
# Two signals, either one sheds:
#   * queue time: Caddy stamps `X-Request-Start: t=<unix ms>` (deploy/Caddyfile, overwriting
#     whatever the client sent); budget LOAD_SHED_QUEUE_MS (default 2000 ms).
#   * accept queue: connections the kernel accepted for Puma's listener that no worker has
#     taken yet (Linux TCP_INFO on the listening socket: tcpi_unacked = queue length). Covers
#     callers inside the Docker network that do not pass through Caddy. Budget
#     LOAD_SHED_ACCEPT_QUEUE (default 256). Read at most every 25 ms per process.
#   * worker backlog: requests this Puma worker has read (keep-alive connections never reach the
#     accept queue again) that wait for a free thread (`Puma::Server#backlog`). Budget
#     LOAD_SHED_BACKLOG (default 100 = 20 requests queued per thread at 5 threads, about 1-2 s of work;
#     perf-check at 300 req/s on a busy host showed backlogs of 25-40 that drain on their own).
#
# Money safety: nothing has run when we shed (no Idempotency-Key claimed, no transaction), so
# a retry with the same key and body is processed normally. /up (health) is never shed.
# LOAD_SHED=off disables it.
require "socket"

module W8
  class LoadShedder
    EXEMPT = %w[/up].freeze
    TCP_INFO_UNACKED = 24   # struct tcp_info: 8 x u8, then u32 rto, ato, snd_mss, rcv_mss, unacked
    REFRESH_S = 0.025

    class << self
      attr_writer :accept_queue_reader, :backlog_reader
      def accept_queue_reader = @accept_queue_reader ||= method(:listener_queue)
      def backlog_reader = @backlog_reader ||= method(:worker_backlog)

      def worker_backlog
        server = defined?(::Puma::Server) && ::Puma::Server.respond_to?(:current) && ::Puma::Server.current
        server.respond_to?(:backlog) ? server.backlog.to_i : nil
      end
      def shed_count = @shed_count.to_i
      def count! = @shed_count = shed_count + 1

      # Length of the accept queue of Puma's TCP listener (Linux only; nil anywhere else).
      def listener_queue
        server = defined?(::Puma::Server) && ::Puma::Server.respond_to?(:current) && ::Puma::Server.current
        ios = server && server.respond_to?(:binder) ? server.binder.ios : []
        lsn = ios.find { _1.is_a?(TCPServer) }
        lsn && queue_length(lsn)
      end

      def queue_length(sock)
        return nil unless defined?(Socket::TCP_INFO)
        data = sock.getsockopt(Socket::IPPROTO_TCP, Socket::TCP_INFO).data
        data.bytesize >= TCP_INFO_UNACKED + 4 ? data.byteslice(TCP_INFO_UNACKED, 4).unpack1("L") : nil
      rescue SystemCallError, IOError
        nil
      end
    end

    def initialize(app, queue_ms: ENV.fetch("LOAD_SHED_QUEUE_MS", 2000), accept_queue: ENV.fetch("LOAD_SHED_ACCEPT_QUEUE", 256),
                   backlog: ENV.fetch("LOAD_SHED_BACKLOG", 100),
                   enabled: ENV.fetch("LOAD_SHED", "on") != "off")
      @app, @queue_ms, @accept_max, @backlog_max, @enabled = app, Integer(queue_ms), Integer(accept_queue), Integer(backlog), enabled
      @checked_at = 0.0
      @queue = 0
    end

    def call(env)
      return @app.call(env) unless @enabled && !EXEMPT.include?(env["PATH_INFO"])
      waited = queue_time_ms(env)
      if waited && waited > @queue_ms
        shed(env, "queue_time", waited)
      elsif (depth = accept_queue) && depth > @accept_max
        shed(env, "accept_queue", depth)
      elsif (waiting = self.class.backlog_reader.call) && waiting > @backlog_max
        shed(env, "worker_backlog", waiting)
      else
        @app.call(env)
      end
    end

    # `t=1734771234567` (ms), also seconds (`1734771234.567`) or microseconds, as proxies send it.
    # Anything in the future or older than an hour is a skewed clock or a forged header: ignored.
    def queue_time_ms(env)
      raw = env["HTTP_X_REQUEST_START"].to_s.delete_prefix("t=")
      return nil unless raw.match?(/\A\d{9,16}(\.\d+)?\z/)
      v = raw.to_f
      ms = v > 1e14 ? v / 1000.0 : (v > 1e11 ? v : v * 1000.0)
      waited = Process.clock_gettime(Process::CLOCK_REALTIME, :float_millisecond) - ms
      waited.between?(0, 3_600_000) ? waited : nil
    end

    private

    def accept_queue
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      if now - @checked_at >= REFRESH_S
        @checked_at = now
        @queue = self.class.accept_queue_reader.call
      end
      @queue
    end

    def shed(env, why, value)
      self.class.count!
      if (self.class.shed_count % 100) == 1
        Rails.logger.warn("[load-shed] #{why}=#{value.round} -> 503 (total #{self.class.shed_count} in this process)")
      end
      headers = { "retry-after" => "1", "cache-control" => "no-store", "x-load-shed" => why }
      if env["PATH_INFO"].to_s.start_with?("/api/")
        body = { error: { type: "api_error", code: "overloaded",
                          message: "The service is overloaded. Nothing was done; retry after a second with the same Idempotency-Key." } }
        [503, headers.merge("content-type" => "application/json; charset=utf-8"), [JSON.generate(body)]]
      else
        [503, headers.merge("content-type" => "text/plain; charset=utf-8"), ["Busy - please retry in a moment.\n"]]
      end
    end
  end
end

# First in the stack (before the bad-request guard, Rack::Attack and Rails): a shed request
# must cost microseconds, not a Rails dispatch.
Rails.application.config.middleware.insert_before 0, W8::LoadShedder
