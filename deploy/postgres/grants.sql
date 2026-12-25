-- Per-database grants (run after "\connect <db>" as the superuser; idempotent).
-- Also safe to run any time after new migrations.
\set ON_ERROR_STOP on
ALTER SCHEMA public OWNER TO qasidpay_migrator;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO qasidpay_app;

-- Objects created earlier by the superuser -> owned by the migrator
-- (extension members such as citext's functions stay with the extension).
DO $$
DECLARE o record;
BEGIN
  FOR o IN
    SELECT c.oid, c.relname, c.relkind FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
     WHERE c.relkind IN ('r','p','S','v','m')
       AND pg_get_userbyid(c.relowner) <> 'qasidpay_migrator'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('e','i','a'))
  LOOP
    EXECUTE format('ALTER %s public.%I OWNER TO qasidpay_migrator',
      CASE o.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, o.relname);
  END LOOP;
  FOR o IN
    SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace AND n.nspname = 'public'
     WHERE pg_get_userbyid(p.proowner) <> 'qasidpay_migrator'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO qasidpay_migrator', o.oid::regprocedure);
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO qasidpay_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO qasidpay_app;
ALTER DEFAULT PRIVILEGES FOR ROLE qasidpay_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO qasidpay_app;
ALTER DEFAULT PRIVILEGES FOR ROLE qasidpay_migrator IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO qasidpay_app;

-- Ledger history + audit trail: the runtime role may only INSERT (and seal entries).
-- The append-only triggers say the same thing; this is the second, independent lock.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['postings','journal_entries','ledger_blocks','audit_logs','balance_checkpoints','screening_results','ledger_audit_records','ledger_audit_seals'] LOOP   -- W8 layers: the last three
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON public.%I FROM qasidpay_app', t);
    END IF;
  END LOOP;
  IF to_regclass('public.journal_entries') IS NOT NULL THEN
    GRANT UPDATE (ledger_block_id) ON public.journal_entries TO qasidpay_app;   -- sealing only
  END IF;
  IF to_regclass('public.money_out_freezes') IS NOT NULL THEN   -- W8 layers: freezes are history (cleared, never deleted)
    REVOKE DELETE, TRUNCATE ON public.money_out_freezes FROM qasidpay_app;
  END IF;
  IF to_regclass('public.ops_approvals') IS NOT NULL THEN
    REVOKE DELETE, TRUNCATE ON public.ops_approvals FROM qasidpay_app;
  END IF;
  FOREACH t IN ARRAY ARRAY['schema_migrations','ar_internal_metadata'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.%I FROM qasidpay_app', t);
    END IF;
  END LOOP;
END $$;
