-- Least-privilege database roles (run by bin/vault-init as the superuser; idempotent).
-- psql variables expected: :migrator_pw :app_pw :ci_pw :pgbouncer_pw  (fed on stdin, never on a command line)
--
--   qasidpay_migrator  owns every database + object. Used ONLY by the `migrate` job.
--   qasidpay_app       runtime (web, jobs, runners): SELECT/INSERT/UPDATE/DELETE only.
--                      Not owner -> cannot ALTER/DROP/DISABLE TRIGGER; not superuser.
--                      No UPDATE/DELETE at all on ledger history + audit log.
--   qasidpay_ci        owns the throw-away test database only.
--   qasidpay_pgbouncer PgBouncer's auth_user (W3): may only call pgbouncer.get_auth()
--                      (deploy/postgres/pgbouncer.sql), which returns qasidpay_app's SCRAM verifier.
--   qasidpay           bootstrap superuser: break-glass only, password in the vault.
\set ON_ERROR_STOP on

SELECT format('CREATE ROLE %I', r)
  FROM unnest(ARRAY['qasidpay_migrator','qasidpay_app','qasidpay_ci','qasidpay_pgbouncer']) AS r
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec

ALTER ROLE qasidpay_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 10  PASSWORD :'migrator_pw';
ALTER ROLE qasidpay_app      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 400 PASSWORD :'app_pw';
ALTER ROLE qasidpay_ci       LOGIN NOSUPERUSER CREATEDB   NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 60  PASSWORD :'ci_pw';
ALTER ROLE qasidpay_pgbouncer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 5 PASSWORD :'pgbouncer_pw';
-- belt and braces: even a bad query plan can't hold the runtime role's locks forever
ALTER ROLE qasidpay_app SET lock_timeout = '5s';
ALTER ROLE qasidpay_app SET idle_in_transaction_session_timeout = '60s';
-- W3: behind PgBouncer (transaction pooling) a per-connection SET would land on a random
-- server connection, so the runtime timeouts live on the role and apply to every backend.
ALTER ROLE qasidpay_app SET statement_timeout = '15s';

-- test DB: must belong to the ci role (drop an old one owned by the superuser)
SELECT 'DROP DATABASE qasidpay_test WITH (FORCE)'
  FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
 WHERE d.datname = 'qasidpay_test' AND r.rolname <> 'qasidpay_ci' \gexec

SELECT format('CREATE DATABASE %I OWNER qasidpay_migrator', d)
  FROM unnest(ARRAY['qasidpay_production','qasidpay_production_cache','qasidpay_production_queue','qasidpay_production_cable']) AS d
 WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = d) \gexec

SELECT format('ALTER DATABASE %I OWNER TO qasidpay_migrator', d),
       format('REVOKE ALL ON DATABASE %I FROM PUBLIC', d),
       format('GRANT CONNECT ON DATABASE %I TO qasidpay_app', d),
       format('GRANT CONNECT ON DATABASE %I TO qasidpay_pgbouncer', d)
  FROM unnest(ARRAY['qasidpay_production','qasidpay_production_cache','qasidpay_production_queue','qasidpay_production_cable']) AS d \gexec

-- per-database hardening follows in grants.sql (bin/vault-init runs it after \connect to each DB)
