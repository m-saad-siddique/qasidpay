-- PgBouncer auth_query support (W3). Run by bin/vault-init as the superuser, in
-- qasidpay_production only (PgBouncer's auth_dbname). Idempotent.
--
-- PgBouncer logs in as qasidpay_pgbouncer and asks for the SCRAM verifier of the
-- role a client wants to use. The function runs as its owner (SECURITY DEFINER, the
-- superuser, who alone can read pg_shadow) and answers ONLY for qasidpay_app: the
-- pooler can never be used to log in as the migrator, ci or the superuser.
\set ON_ERROR_STOP on
CREATE SCHEMA IF NOT EXISTS pgbouncer AUTHORIZATION qasidpay;
REVOKE ALL ON SCHEMA pgbouncer FROM PUBLIC;
GRANT USAGE ON SCHEMA pgbouncer TO qasidpay_pgbouncer;

CREATE OR REPLACE FUNCTION pgbouncer.get_auth(p_usename text)
RETURNS TABLE (usename name, passwd text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT s.usename, s.passwd FROM pg_catalog.pg_shadow s
   WHERE s.usename = p_usename AND s.usename = 'qasidpay_app'
$$;
ALTER FUNCTION pgbouncer.get_auth(text) OWNER TO qasidpay;
REVOKE ALL ON FUNCTION pgbouncer.get_auth(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pgbouncer.get_auth(text) TO qasidpay_pgbouncer;
