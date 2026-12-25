# The QasidChain relayer - a single long-running process (service chain-relayer).
#
#   * leader election: a session advisory lock; a second copy waits as hot standby
#   * wakes on Postgres NOTIFY qasidchain (payment committed, receipt queued), else every 100 ms
#   * settler loop: instant settlement in the LEDGER (never waits for the chain)
#   * chain loop:   follow the head, index blocks, confirm receipts, queue + submit anchors
#                   for sealed ledger blocks and settlement micro-batches, re-broadcast
#                   stale txs, push explorer updates (chain down -> work stays queued)
#   * health loop:  probe each validator, steer the writer away from dead nodes
module Chain
  module Relayer
    LOCK = "qasidchain-relayer"
    ALIVE_FILE = "/tmp/chain-relayer.alive"
    TICK = 0.1

    module_function

    def log(msg)
      Rails.logger.warn("[chain-relayer] #{msg}")   # production logger writes to STDOUT
    end

    # Three independent loops so that money NEVER waits for the chain:
    #   settler  - instant settlement in the ledger (DB only), woken by NOTIFY
    #   chain    - follow head, confirm receipts, submit anchors + settlement batches
    #   health   - probe every validator (a dead node can take seconds to time out)
    # The main thread holds the leader lock, restarts a crashed loop, and heartbeats.
    def run
      $stdout.sync = true
      conn = ActiveRecord::Base.connection
      until conn.select_value(ActiveRecord::Base.sanitize_sql_array(["SELECT pg_try_advisory_lock(hashtext(?))", LOCK]))
        log "another relayer is leader - standing by"
        sleep 2
      end
      log "leader; chain #{Chain.chain_id}, nodes #{Chain.rpc_urls.join(',')}"
      worker = Worker.new
      loops = {
        settler: -> { listening { |c| drain_notifications(c, TICK); worker.settle } },
        chain:   -> { listening { |c| drain_notifications(c, TICK); worker.chain_tick } },
        health:  -> { loop { worker.health_tick; sleep 2 } }
      }
      threads = {}
      loop do
        loops.each do |name, body|
          next if threads[name]&.alive?
          log "starting #{name} loop" if threads.key?(name)
          threads[name] = Thread.new { Thread.current.name = "chain-#{name}"; supervised(name, &body) }
        end
        # A DB restart silently drops the session lock: stop (the container restarts and
        # re-elects) rather than keep writing while a standby may have become leader.
        unless leader?(conn)
          log "leader lock lost (database connection reset) - exiting for a clean re-election"
          exit!(1)
        end
        FileUtils.touch(ALIVE_FILE)
        sleep 2
      end
    ensure
      conn&.select_value(ActiveRecord::Base.sanitize_sql_array(["SELECT pg_advisory_unlock(hashtext(?))", LOCK]))
    end

    # W6: is a relayer leader alive right now? (any backend holding the leader lock; the
    # single-bigint advisory key shows up in pg_locks as classid = high 32 bits, objid = low).
    # Used by the safety-net sweep to decide whether to leave fresh payments to the relayer.
    def leader_alive?
      ActiveRecord::Base.uncached { ActiveRecord::Base.connection.select_value(ActiveRecord::Base.sanitize_sql_array([<<~SQL, LOCK])) }
        SELECT EXISTS (SELECT 1 FROM pg_locks l, (SELECT hashtext(?)::bigint AS k) h
                        WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
                          AND l.classid = ((h.k >> 32) & 4294967295)::oid AND l.objid = (h.k & 4294967295)::oid)
      SQL
    rescue ActiveRecord::ActiveRecordError
      false
    end

    def leader?(conn)
      conn.select_value("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid = pg_backend_pid())")
    rescue ActiveRecord::ActiveRecordError
      false
    end

    def supervised(name)
      yield
    rescue StandardError => e
      log "#{name} loop crashed: #{e.class}: #{e.message.first(200)}"
      sleep 1
    end

    def listening
      ActiveRecord::Base.connection_pool.with_connection do |c|
        c.execute("LISTEN qasidchain")
        loop { yield c }
      ensure
        c.execute("UNLISTEN *")
      end
    end

    def drain_notifications(conn, timeout)
      raw = conn.raw_connection
      got = raw.wait_for_notify(timeout)
      got = raw.wait_for_notify(0) while got
    end

    class Worker
      attr_reader :submitter, :follower

      def initialize(rpc: Chain.rpc, key: Chain.signer)
        @rpc = rpc
        @key = key
        @ready = false
        @every = Hash.new(0.0)
        @chain_up = false
      end

      # Synchronous single pass (tests); production runs the three loops in threads.
      def tick
        settled = settle
        chain_tick
        settled
      end

      def settle
        InstantSettlementService.settle_due!(limit: 300)
      rescue ActiveRecord::ActiveRecordError => e
        Relayer.log("settle db error: #{e.class}: #{e.message.first(200)}")
        sleep 0.5
        0
      end

      # Probes all validators; marks dead ones so the writer skips them right away.
      def health_tick
        snap = Health.refresh!(rpc: @rpc)
        snap["nodes"].each { |n| @rpc.mark(n["rpc"], n["up"]) if n["rpc"] }
        snap
      rescue StandardError => e
        Relayer.log("health error: #{e.class}: #{e.message.first(160)}")
      end

      def chain_tick
        boot! unless @ready
        new_blocks = @follower.poll!
        @chain_up = true
        confirmed = new_blocks.any? || due?(:confirm, 1.0) ? @submitter.confirm_open! : []
        if due?(:anchor_scan, 1.0)
          @anchorer.enqueue_missing!
          @anchorer.reconcile!
        end
        @anchorer.audit! if due?(:anchor_audit, 30.0)   # W8: rewritten ledger blocks freeze their mode
        @anchorer.submit_queued!
        @writer.submit_queued!
        @submitter.resend_stale! if due?(:resend, 2.0)
        Broadcaster.publish(blocks: new_blocks, txs: confirmed, stats: due?(:stats, 1.0))
      rescue Chain::Unreachable => e
        Relayer.log("chain unreachable: #{e.message.first(160)}") if @chain_up || due?(:down_log, 10.0)
        @chain_up = false
        sleep 0.5
      rescue Chain::RpcError => e
        Relayer.log("rpc error: #{e.message.first(200)}")
        @submitter&.reset_nonce! if e.message.match?(/nonce/i)
        sleep 0.2
      rescue Chain::Error => e
        Relayer.log("chain error: #{e.message.first(200)}")
        sleep 2
      rescue ActiveRecord::ActiveRecordError => e
        Relayer.log("chain db error: #{e.class}: #{e.message.first(200)}")
        sleep 0.5
      end

      def boot!
        actual = @rpc.call("eth_chainId").to_i(16)
        raise Chain::Error, "connected to chain #{actual}, expected #{Chain.chain_id}" unless actual == Chain.chain_id
        @submitter = Submitter.new(rpc: @rpc, key: @key, chain_id: actual)
        Deployer.ensure!(submitter: @submitter, rpc: @rpc)
        @follower = Follower.new(rpc: @rpc, chain_id: actual)
        @anchorer = Anchorer.new(submitter: @submitter, rpc: @rpc)
        @writer = SettlementWriter.new(submitter: @submitter)
        Chain.nodes   # publish validator metadata for the web processes
        @ready = true
        Relayer.log("ready: operator #{@key.address}, contracts #{DeployedContract.where(chain_id: actual).pluck(:name, :address).to_h}")
      end

      def due?(name, every)
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return false if now - @every[name] < every
        @every[name] = now
      end
    end
  end
end
