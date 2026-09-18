#!/usr/bin/env bash
# W3 - hostname via BIND9 query log.
# CONTRACT section 3: action query ; sensor bind9_querylog.
#   positive: vault-backup.shadow.test  (in CDB, canonical lowercase no trailing dot)
#   control:  intranet-wiki.shadow.test (NOT in CDB)
# Query the local authoritative BIND9 on 127.0.0.1:1053 for an A record.
set -euo pipefail
. "$(dirname "$0")/common.sh"
sm_parse_class "${1:-}"

DNS_SERVER="${SM_W3_SERVER:-127.0.0.1}"
DNS_PORT="${SM_W3_PORT:-1053}"
if [ "$SM_CLASS" = "positive" ]; then NAME="vault-backup.shadow.test"; else NAME="intranet-wiki.shadow.test"; fi

set +e
ANSWER=$(dig "@${DNS_SERVER}" -p "$DNS_PORT" +short +time=5 +tries=1 "$NAME" A 2>/tmp/sm-w3-dig.err)
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  sm_fail W3 query "$NAME" "dig exit $RC: $(tr -d '\n' </tmp/sm-w3-dig.err)"
fi
if [ -z "$ANSWER" ]; then
  # The zone db.shadow.test must define both names; an empty answer means the
  # lab zone is not provisioned as the contract requires.
  sm_fail W3 query "$NAME" "empty answer for $NAME A from ${DNS_SERVER}:${DNS_PORT}"
fi
FIRST=$(printf '%s\n' "$ANSWER" | head -n1)
sm_emit W3 query "$NAME" true ",\"answer\":\"$(sm_json_escape "$FIRST")\""
