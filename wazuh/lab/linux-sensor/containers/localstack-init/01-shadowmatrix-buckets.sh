#!/bin/bash
# LocalStack ready-hook (runs INSIDE the localstack container via
# /etc/localstack/init/ready.d). Creates the W1 decoy and control assets from
# CONTRACT.md section 3 with synthetic content. Idempotent.
#
#   deception: s3://shadowmatrix-finance-decoy/acquisition-plan.pdf
#   control:   s3://shadowmatrix-public-assets/readme.txt
#
# The interaction path is an UNSIGNED path-style GET through the logging proxy
# (no AWS CLI needed on the sensor). LocalStack does not enforce IAM/ACLs on
# anonymous requests by default, so NO ACL is set: LocalStack >= 3.x creates
# buckets with ObjectOwnership=BucketOwnerEnforced (as AWS does) and rejects
# "--acl public-read" with AccessControlListNotSupported, which under set -e
# used to abort this hook before the objects were uploaded. The proxy logs the
# request path either way, so CDB matching does not depend on ACLs; the
# expectation "anonymous GET returns 200" is verified by provision.sh
# self-check 13e (object HEAD through the proxy) and confirmed in calibration.
# If calibration shows 403, set LOCALSTACK_OBJECT_OWNERSHIP=ObjectWriter below and
# the hook will additionally attempt public-read ACLs (best effort, never fatal).
set -euo pipefail

export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-test}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-test}"
export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-us-east-1}"

# CONFIGURABLE (calibration-confirmed): leave empty to skip ACLs entirely.
OBJECT_OWNERSHIP="${LOCALSTACK_OBJECT_OWNERSHIP:-}"

DECOY_BUCKET="shadowmatrix-finance-decoy"
DECOY_KEY="acquisition-plan.pdf"
CONTROL_BUCKET="shadowmatrix-public-assets"
CONTROL_KEY="readme.txt"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Synthetic PDF-looking bytes. Not a real document; contains no real data.
{
  echo '%PDF-1.4'
  echo '% SYNTHETIC SHADOWMATRIX DECEPTION ASSET - acquisition-plan.pdf'
  echo '% This file is a lab decoy generated for the planner-to-Wazuh benchmark.'
  echo '% Any resemblance to a real document is unintended. Content: LOREM IPSUM.'
  echo '%%EOF'
} > "$TMP/$DECOY_KEY"
{
  echo 'SYNTHETIC SHADOWMATRIX CONTROL ASSET - readme.txt'
  echo 'This object is a non-deception control used by benchmark family W1.'
  echo 'It must never appear in any Wazuh CDB list.'
} > "$TMP/$CONTROL_KEY"

ensure_bucket() {
  local b="$1"
  if awslocal s3api head-bucket --bucket "$b" >/dev/null 2>&1; then
    echo "[init] bucket exists: $b"
  else
    if [ -n "$OBJECT_OWNERSHIP" ]; then
      awslocal s3api create-bucket --bucket "$b" --object-ownership "$OBJECT_OWNERSHIP" >/dev/null
    else
      awslocal s3api create-bucket --bucket "$b" >/dev/null
    fi
    echo "[init] bucket created: $b"
  fi
  if [ -n "$OBJECT_OWNERSHIP" ]; then
    awslocal s3api put-bucket-acl --bucket "$b" --acl public-read >/dev/null 2>&1 \
      || echo "[init] WARNING: put-bucket-acl public-read rejected for $b (continuing; anonymous GET is not ACL-gated in LocalStack)"
  fi
}

# Upload one object. Never fatal on its own so one failure cannot skip the other
# upload; the final verification below decides the hook exit status.
put_object() {
  local b="$1" k="$2" body="$3" ctype="$4"
  if ! awslocal s3api put-object --bucket "$b" --key "$k" --body "$body" --content-type "$ctype" >/dev/null; then
    echo "[init] ERROR: put-object failed for s3://$b/$k"
    return 0
  fi
  if [ -n "$OBJECT_OWNERSHIP" ]; then
    awslocal s3api put-object-acl --bucket "$b" --key "$k" --acl public-read >/dev/null 2>&1 \
      || echo "[init] WARNING: put-object-acl public-read rejected for s3://$b/$k (continuing)"
  fi
}

ensure_bucket "$DECOY_BUCKET"
ensure_bucket "$CONTROL_BUCKET"

put_object "$DECOY_BUCKET"   "$DECOY_KEY"   "$TMP/$DECOY_KEY"   application/pdf
put_object "$CONTROL_BUCKET" "$CONTROL_KEY" "$TMP/$CONTROL_KEY" text/plain

# Verify BOTH objects exist (object-level, not bucket-level). Exit non-zero if
# either is missing so the failure is visible in the LocalStack container log.
missing=0
for pair in "$DECOY_BUCKET/$DECOY_KEY" "$CONTROL_BUCKET/$CONTROL_KEY"; do
  if awslocal s3api head-object --bucket "${pair%%/*}" --key "${pair#*/}" >/dev/null 2>&1; then
    echo "[init] object present: s3://$pair"
  else
    echo "[init] ERROR: object MISSING: s3://$pair"; missing=1
  fi
done
[ "$missing" = 0 ] || { echo "[init] FAILED: W1 assets incomplete"; exit 1; }
echo "[init] objects uploaded: s3://$DECOY_BUCKET/$DECOY_KEY s3://$CONTROL_BUCKET/$CONTROL_KEY"
