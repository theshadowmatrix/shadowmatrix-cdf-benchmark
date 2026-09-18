#!/usr/bin/env bash
# W2 - database_name via PostgreSQL jsonlog.
# CONTRACT section 3: actions connect,select ; sensor postgresql_jsonlog.
#   positive: decoy_finance_ledger (in CDB)
#   control:  control_app_config   (NOT in CDB)
# psql is run via `docker exec` inside the postgres container (compose service
# container name shadowmatrix-postgres) as the least-privileged lab role
# lab_reader, connecting to the target dbname and running a bounded
# SELECT count(*) on the synthetic table. log_connections=on records the
# connection with the dbname; log_statement=all records the SELECT.
set -euo pipefail
. "$(dirname "$0")/common.sh"
sm_parse_class "${1:-}"

# ---- Configurable lab details (CALIBRATION MUST CONFIRM) --------------------
# Container name from lab/linux-sensor/containers/postgresql-compose.yml.
PG_CONTAINER="${SM_W2_CONTAINER:-shadowmatrix-postgres}"
# Least-privileged lab role (CONTRACT: lab_reader). Password, if the container's
# pg_hba requires one for TCP, is supplied via SM_W2_PASSWORD (lab-only secret,
# never committed).
PG_USER="${SM_W2_USER:-lab_reader}"
# Name of the synthetic table present in BOTH databases. The lab provisioner
# defines it; this default is a GUESS until calibration confirms it.
PG_TABLE="${SM_W2_TABLE:-synthetic_records}"
# Connect over TCP to the container's loopback so the jsonlog carries a
# client host/port like a real client; set SM_W2_HOST="" to use the socket.
PG_HOST="${SM_W2_HOST-127.0.0.1}"
PG_PORT="${SM_W2_PORT:-5432}"
# -----------------------------------------------------------------------------

if [ "$SM_CLASS" = "positive" ]; then DBNAME="decoy_finance_ledger"; else DBNAME="control_app_config"; fi
SQL="SELECT count(*) FROM ${PG_TABLE};"

HOST_ARGS=()
if [ -n "$PG_HOST" ]; then HOST_ARGS=(-h "$PG_HOST" -p "$PG_PORT"); fi

set +e
OUT=$(docker exec -e PGPASSWORD="${SM_W2_PASSWORD:-}" "$PG_CONTAINER" \
        psql "${HOST_ARGS[@]}" -U "$PG_USER" -d "$DBNAME" -v ON_ERROR_STOP=1 -tAc "$SQL" 2>/tmp/sm-w2-psql.err)
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  sm_fail W2 "connect,select" "$DBNAME" "docker exec psql exit $RC: $(tr -d '\n' </tmp/sm-w2-psql.err)"
fi
COUNT=$(printf '%s' "$OUT" | tr -d '[:space:]')
case "$COUNT" in
  ''|*[!0-9]*) sm_fail W2 "connect,select" "$DBNAME" "unexpected psql output: $OUT" ;;
esac
sm_emit W2 "connect,select" "$DBNAME" true ",\"rowCount\":$COUNT,\"table\":\"$(sm_json_escape "$PG_TABLE")\",\"user\":\"$(sm_json_escape "$PG_USER")\""
