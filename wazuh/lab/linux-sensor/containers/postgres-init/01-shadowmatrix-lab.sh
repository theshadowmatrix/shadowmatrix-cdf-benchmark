#!/bin/bash
# PostgreSQL init hook (runs INSIDE postgres:16-alpine on FIRST initialisation
# of the data volume, as the postgres OS user, via /docker-entrypoint-initdb.d).
# Creates the W2 assets from CONTRACT.md section 3:
#   deception database: decoy_finance_ledger
#   control database:   control_app_config
# each with one synthetic table, plus least-privileged role lab_reader
# (LOGIN, CONNECT + SELECT only; NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT).
# The lab_reader password is read from LAB_READER_PASSWORD_FILE and never echoed.
set -euo pipefail

READER_PW="$(cat "${LAB_READER_PASSWORD_FILE:?LAB_READER_PASSWORD_FILE not set}")"
[ -n "$READER_PW" ] || { echo "empty lab_reader password" >&2; exit 1; }

psql -v ON_ERROR_STOP=1 -v reader_pw="$READER_PW" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
-- role (idempotent)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lab_reader') THEN
    CREATE ROLE lab_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 5;
  END IF;
END
$$;
ALTER ROLE lab_reader PASSWORD :'reader_pw';

-- databases
SELECT 'CREATE DATABASE decoy_finance_ledger' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'decoy_finance_ledger')\gexec
SELECT 'CREATE DATABASE control_app_config'  WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'control_app_config')\gexec

-- lab_reader may connect ONLY to the two lab databases
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE decoy_finance_ledger FROM PUBLIC;
REVOKE CONNECT ON DATABASE control_app_config  FROM PUBLIC;
GRANT CONNECT ON DATABASE decoy_finance_ledger TO lab_reader;
GRANT CONNECT ON DATABASE control_app_config  TO lab_reader;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname decoy_finance_ledger <<'SQL'
-- One synthetic table per database. The table name synthetic_records is shared
-- by both databases so interactions/families/w2.sh can run the same bounded
-- SELECT count(*) against either (its SM_W2_TABLE default).
CREATE TABLE IF NOT EXISTS synthetic_records (
  entry_id     integer PRIMARY KEY,
  posted_on    date NOT NULL,
  account      text NOT NULL,
  amount_cents bigint NOT NULL,
  memo         text
);
INSERT INTO synthetic_records (entry_id, posted_on, account, amount_cents, memo) VALUES
  (1, DATE '2026-01-15', 'SYNTHETIC-ACQ-ESCROW',     125000000, 'synthetic decoy row - not real'),
  (2, DATE '2026-02-01', 'SYNTHETIC-ADVISORY',         4500000, 'synthetic decoy row - not real'),
  (3, DATE '2026-03-10', 'SYNTHETIC-DUE-DILIGENCE',     980000, 'synthetic decoy row - not real')
ON CONFLICT (entry_id) DO NOTHING;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO lab_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO lab_reader;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname control_app_config <<'SQL'
CREATE TABLE IF NOT EXISTS synthetic_records (
  setting_key   text PRIMARY KEY,
  setting_value text NOT NULL,
  updated_at    timestamptz NOT NULL DEFAULT now()
);
INSERT INTO synthetic_records (setting_key, setting_value) VALUES
  ('feature.dark_mode', 'true'),
  ('ui.items_per_page', '25'),
  ('lab.note', 'synthetic control row - not real')
ON CONFLICT (setting_key) DO NOTHING;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO lab_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO lab_reader;
SQL

echo "[init] shadowmatrix lab databases and lab_reader role ready"
