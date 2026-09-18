#!/usr/bin/env bash
# Shared helpers for the ShadowMatrix Wazuh benchmark interaction scripts.
# Sourced by w1.sh .. w5.sh. Runs ON the sensor VM only (192.168.56.24).
# Never targets the manager (192.168.56.21) or any Windows host.

# Usage: sm_parse_class "$1"  -> sets SM_CLASS to "positive" or "control", or exits 2.
sm_parse_class() {
  case "${1:-}" in
    positive|control) SM_CLASS="$1" ;;
    *) echo "usage: $0 positive|control" >&2; exit 2 ;;
  esac
}

# JSON-escape a string (backslash, double quote, control chars sufficient for our values).
sm_json_escape() {
  local s="$1"
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\t'/\\t}
  printf '%s' "$s"
}

# sm_emit FAMILY ACTION TARGET OK EXTRA_JSON_FIELDS
# Prints exactly one line of JSON to stdout. EXTRA must be either empty or a
# comma-prefixed fragment such as ',"httpCode":"200"'.
sm_emit() {
  local family="$1" action="$2" target="$3" ok="$4" extra="${5:-}"
  printf '{"family":"%s","class":"%s","action":"%s","target":"%s","ok":%s%s}\n' \
    "$(sm_json_escape "$family")" "$(sm_json_escape "$SM_CLASS")" \
    "$(sm_json_escape "$action")" "$(sm_json_escape "$target")" "$ok" "$extra"
}

sm_fail() {
  # sm_fail FAMILY ACTION TARGET MESSAGE
  echo "$1 $SM_CLASS failed: $4" >&2
  sm_emit "$1" "$2" "$3" false ",\"error\":\"$(sm_json_escape "$4")\""
  exit 1
}
