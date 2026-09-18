#!/usr/bin/env bash
# W5 - file_path via Linux auditd (audit key shadowmatrix_read).
# CONTRACT section 3: action read ; sensor linux_auditd.
#   positive: /opt/shadowmatrix-wazuh-lab/audit/decoy-ssh-backup.key (in CDB)
#   control:  /opt/shadowmatrix-wazuh-lab/audit/control-readme.txt   (NOT in CDB)
# Read the whole file to /dev/null; the auditd watch on the directory
# (lab/linux-sensor/auditd/shadowmatrix.rules, -k shadowmatrix_read) records
# the open/read syscall with audit.file.name = the absolute path.
set -euo pipefail
. "$(dirname "$0")/common.sh"
sm_parse_class "${1:-}"

AUDIT_DIR="${SM_W5_DIR:-/opt/shadowmatrix-wazuh-lab/audit}"
if [ "$SM_CLASS" = "positive" ]; then FILE="decoy-ssh-backup.key"; else FILE="control-readme.txt"; fi
TARGET="${AUDIT_DIR}/${FILE}"

[ -f "$TARGET" ] || sm_fail W5 read "$TARGET" "target file does not exist"
if ! cat "$TARGET" > /dev/null 2>/tmp/sm-w5-cat.err; then
  sm_fail W5 read "$TARGET" "cat failed: $(tr -d '\n' </tmp/sm-w5-cat.err)"
fi
SIZE=$(stat -c %s "$TARGET" 2>/dev/null || echo -1)
sm_emit W5 read "$TARGET" true ",\"bytesRead\":$SIZE"
