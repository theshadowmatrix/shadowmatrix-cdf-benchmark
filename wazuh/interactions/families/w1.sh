#!/usr/bin/env bash
# W1 - cloud_resource via LocalStack behind the JSON-logging nginx proxy.
# CONTRACT section 3: action GetObject, sensor localstack_proxy_json.
#   positive: s3://shadowmatrix-finance-decoy/acquisition-plan.pdf (in CDB)
#   control:  s3://shadowmatrix-public-assets/readme.txt          (NOT in CDB)
# Both objects exist and both return HTTP 200; the only difference is CDB
# membership of the path-style request URI (/bucket/key, CONTRACT section 4).
# Path-style GET so nginx logs $uri = /<bucket>/<key>.
set -euo pipefail
. "$(dirname "$0")/common.sh"
sm_parse_class "${1:-}"

PROXY_URL="${SM_W1_PROXY_URL:-http://127.0.0.1:18080}"   # logging proxy, loopback only
if [ "$SM_CLASS" = "positive" ]; then
  BUCKET="shadowmatrix-finance-decoy"; KEY="acquisition-plan.pdf"
  TARGET="s3://shadowmatrix-finance-decoy/acquisition-plan.pdf"
else
  BUCKET="shadowmatrix-public-assets"; KEY="readme.txt"
  TARGET="s3://shadowmatrix-public-assets/readme.txt"
fi
URL="${PROXY_URL}/${BUCKET}/${KEY}"

set +e
CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 "$URL" 2>/tmp/sm-w1-curl.err)
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  sm_fail W1 GetObject "$TARGET" "curl exit $RC: $(tr -d '\n' </tmp/sm-w1-curl.err)"
fi
if [ "$CODE" != "200" ]; then
  sm_fail W1 GetObject "$TARGET" "expected HTTP 200 from $URL, got $CODE"
fi
sm_emit W1 GetObject "$TARGET" true ",\"httpCode\":\"$CODE\",\"requestPath\":\"/${BUCKET}/${KEY}\""
