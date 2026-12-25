require "net/http"

# Ethereum JSON-RPC client with fail-over across validators.
#   rpc.call("eth_blockNumber")               -> "0x1a"
#   rpc.batch([["eth_getBalance", [a, "latest"]], ...]) -> [result, ...]
# A node that refuses/times out is skipped for a few seconds and the next one is
# tried, so losing one validator never stops the app (QBFT keeps finalizing with 3/4).
module Chain
  class Rpc
    TIMEOUT = 2.0
    COOLDOWN = 5.0

    attr_reader :urls

    def initialize(urls, timeout: TIMEOUT)
      @urls = Array(urls)
      @timeout = timeout
      @down_until = {}
      @id = 0
      @mutex = Mutex.new
    end

    def call(method, *params) = unwrap(request({ jsonrpc: "2.0", id: next_id, method:, params: }))

    # One HTTP round trip for many calls. Errors come back per item (raised lazily).
    def batch(calls)
      return [] if calls.empty?
      reqs = calls.map { |m, p| { jsonrpc: "2.0", id: next_id, method: m, params: p || [] } }
      res = request(reqs)
      by_id = Array(res).index_by { |r| r["id"] }
      reqs.map { |r| by_id[r[:id]] || { "error" => { "message" => "missing response" } } }
    end

    # Health prober verdict: a dead node is skipped until it is seen alive again.
    def mark(url, up)
      return unless @urls.include?(url)
      @mutex.synchronize { up ? @down_until.delete(url) : (@down_until[url] = monotonic + 3600) }
    end

    def batch_results(calls) = batch(calls).map { |r| unwrap(r) }

    # Talk to ONE specific node (health checks); never fails over.
    # One-shot connection (probes run in short-lived threads: nothing to keep alive).
    def call_on(url, method, *params, timeout: 1.5)
      uri = URI(url)
      body = JSON.generate({ jsonrpc: "2.0", id: next_id, method:, params: })
      res = Net::HTTP.start(uri.host, uri.port, open_timeout: timeout, read_timeout: timeout) do |h|
        h.post(uri.request_uri, body, "Content-Type" => "application/json")
      end
      raise Unreachable, "HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)
      unwrap(JSON.parse(res.body))
    rescue SystemCallError, IOError, Timeout::Error, SocketError, Net::HTTPBadResponse, JSON::ParserError, EOFError => e
      raise Unreachable, e.class.name
    end

    private

    def next_id = @mutex.synchronize { @id += 1 }

    def request(payload)
      errors = []
      ordered_urls.each do |url|
        return post(url, payload)
      rescue Unreachable => e
        @mutex.synchronize { @down_until[url] = monotonic + COOLDOWN }
        errors << "#{URI(url).host}: #{e.message}"
      end
      raise Unreachable, "no chain node reachable (#{errors.join('; ')})"
    end

    # Healthy nodes first (in configured order), cooling-down nodes last.
    def ordered_urls
      now = monotonic
      @urls.partition { |u| @mutex.synchronize { (@down_until[u] || 0) <= now } }.flatten
    end

    def post(url, payload, timeout: @timeout)
      uri = URI(url)
      http = connection(uri, timeout)
      res = http.request(Net::HTTP::Post.new(uri.request_uri, "Content-Type" => "application/json").tap { |r| r.body = JSON.generate(payload) })
      raise Unreachable, "HTTP #{res.code}" unless res.is_a?(Net::HTTPSuccess)
      JSON.parse(res.body)
    rescue SystemCallError, IOError, Timeout::Error, SocketError, OpenSSL::SSL::SSLError, Net::HTTPBadResponse, JSON::ParserError, EOFError => e
      drop_connection(uri)
      raise Unreachable, e.class.name
    end

    # Keep-alive connection per thread and node: no TCP handshake per call.
    def connection(uri, timeout)
      pool = (Thread.current[:qasidchain_http] ||= {})
      key = "#{uri.host}:#{uri.port}:#{timeout}"
      http = pool[key]
      return http if http&.started?
      http = Net::HTTP.new(uri.host, uri.port)
      http.open_timeout = timeout
      http.read_timeout = timeout * 2
      http.keep_alive_timeout = 30
      http.start
      pool[key] = http
    end

    def drop_connection(uri)
      pool = Thread.current[:qasidchain_http] or return
      pool.keys.select { |k| k.start_with?("#{uri.host}:#{uri.port}:") }.each do |k|
        http = pool.delete(k)
        begin
          http.finish if http&.started?
        rescue IOError
          nil
        end
      end
    end

    def unwrap(res)
      if (err = res["error"])
        raise RpcError.new(err["message"].to_s, code: err["code"], data: err["data"])
      end
      res["result"]
    end

    def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
