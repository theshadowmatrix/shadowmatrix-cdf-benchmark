#!/usr/bin/env bash
# =============================================================================
# ShadowMatrix planner-to-Wazuh benchmark: Linux SENSOR VM provisioning.
# Runs as root inside shadowmatrix-linux-sensor (192.168.56.24). Idempotent:
# safe to re-run with `vagrant provision`.
#
# Identifiers come from ../../CONTRACT.md (sections 2 and 3). Method comes from
# ../../../WAZUH_PLANNER_EXPERIMENT_DESIGN.md (section 8).
#
# What it does (in order):
#   1  preflight (root, Ubuntu 24.04, staged sources present, owns sensor IP)
#   2  timezone UTC + systemd-timesyncd
#   3  lab tree /opt/shadowmatrix-wazuh-lab and the decoy/control files
#   4  base packages (bind9, auditd, postgresql-client, curl, jq, python3, optional awscli)
#   5  docker-ce from Docker's apt repo, version resolved once and pinned
#   6  wazuh-agent=4.14.7-1 from packages.wazuh.com, agent config fragment applied
#   7  auditd rules (deception AND control watched, key shadowmatrix_read)
#   8  BIND9 on 127.0.0.1/192.168.56.24 port 1053, zone shadow.test, query log
#   9  lab-only random PostgreSQL passwords (0600, never printed)
#  10  compose stacks: LocalStack + nginx JSON proxy, PostgreSQL jsonlog
#  11  helper tools (bin/s3get.py)
#  12  versions -> results/provision-versions.json
#  13  self-check (listeners, agent connected, services, decoy/control files)
#
# Environment (all optional; defaults are the contract values):
#   MANAGER_IP=192.168.56.21   SENSOR_IP=192.168.56.24
#   WAZUH_AGENT_NAME=shadowmatrix-linux-sensor   WAZUH_AGENT_PKG_VERSION=4.14.7-1
#   LAB_SRC=/home/vagrant/shadowmatrix-lab/linux-sensor  (staged copy of lab/linux-sensor)
#   INSTALL_AWSCLI=auto|yes|no   (auto = install only if apt has a candidate)
#   SM_REQUIRE_AGENT_CONNECTED=1 (0 = warn instead of fail when the manager is down)
#   SM_LISTENER_ALLOW_PORTS="22 68 546"  ports allowed on any interface (sshd/DHCP)
#   DRY_RUN=1                    print the step plan and exit without changing anything
#   SM_ONLY_SELFCHECK=1          skip installation, run only step 13
#
# Nothing here touches the Wazuh manager or any other agent.
# =============================================================================
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8

# ----------------------------------------------------------------------------
# Fixed identifiers (CONTRACT.md) and tunables
# ----------------------------------------------------------------------------
MANAGER_IP="${MANAGER_IP:-192.168.56.21}"
SENSOR_IP="${SENSOR_IP:-192.168.56.24}"
AGENT_NAME="${WAZUH_AGENT_NAME:-shadowmatrix-linux-sensor}"
WAZUH_AGENT_PKG_VERSION="${WAZUH_AGENT_PKG_VERSION:-4.14.7-1}"
WAZUH_APT_REPO="https://packages.wazuh.com/4.x/apt"
WAZUH_GPG_URL="https://packages.wazuh.com/key/GPG-KEY-WAZUH"
WAZUH_KEYRING="/usr/share/keyrings/wazuh.gpg"
DOCKER_KEYRING="/etc/apt/keyrings/docker.asc"

LAB_ROOT="/opt/shadowmatrix-wazuh-lab"
LAB_SRC="${LAB_SRC:-/home/vagrant/shadowmatrix-lab/linux-sensor}"
RESULTS_DIR="$LAB_ROOT/results"
INPUTS_DIR="$LAB_ROOT/inputs"
VERSIONS_JSON="$RESULTS_DIR/provision-versions.json"
DOCKER_PIN_FILE="$RESULTS_DIR/docker-ce.pinned-version"
PG_PASSWORD_FILE="$INPUTS_DIR/pg-lab-password"
PG_READER_PASSWORD_FILE="$INPUTS_DIR/pg-lab-reader-password"
PG_ALPINE_UID=70   # "postgres" user inside postgres:16-alpine

# CONTRACT.md section 3 assets
FIM_DECOY="$LAB_ROOT/fim/decoy-payroll-2026.xlsx"
FIM_CONTROL="$LAB_ROOT/fim/control-notes.txt"
AUDIT_DECOY="$LAB_ROOT/audit/decoy-ssh-backup.key"
AUDIT_CONTROL="$LAB_ROOT/audit/control-readme.txt"

INSTALL_AWSCLI="${INSTALL_AWSCLI:-auto}"
SM_REQUIRE_AGENT_CONNECTED="${SM_REQUIRE_AGENT_CONNECTED:-1}"
SM_LISTENER_ALLOW_PORTS="${SM_LISTENER_ALLOW_PORTS:-22 68 546}"
AGENT_CONNECT_TIMEOUT_S=120
COMPOSE_LOCALSTACK="$LAB_SRC/containers/localstack-compose.yml"
COMPOSE_POSTGRES="$LAB_SRC/containers/postgresql-compose.yml"
DRY_RUN="${DRY_RUN:-0}"
SM_ONLY_SELFCHECK="${SM_ONLY_SELFCHECK:-0}"

log()  { printf '[provision %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
warn() { printf '[provision %s] WARNING: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die()  { printf '[provision %s] FATAL: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; exit 1; }
step() { printf '\n[provision %s] ===== STEP %s =====\n' "$(date -u +%H:%M:%S)" "$*"; }

STEPS=(
  "1 preflight"
  "2 timezone UTC + timesyncd"
  "3 lab tree + decoy/control files"
  "4 base packages"
  "5 docker-ce (pinned)"
  "6 wazuh-agent ${WAZUH_AGENT_PKG_VERSION} + agent config fragment"
  "7 auditd rules"
  "8 BIND9"
  "9 PostgreSQL lab secrets"
  "10 compose stacks (LocalStack+proxy, PostgreSQL)"
  "10b W2 postgres jsonlog normalizer"
  "11 helper tools"
  "12 versions -> ${VERSIONS_JSON}"
  "13 self-check"
)

if [ "$DRY_RUN" = "1" ]; then
  echo "DRY RUN - provision.sh would execute these steps against LAB_ROOT=$LAB_ROOT with MANAGER_IP=$MANAGER_IP SENSOR_IP=$SENSOR_IP:"
  for s in "${STEPS[@]}"; do echo "  $s"; done
  exit 0
fi

# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
apt_update_once_done=0
apt_update_once() {
  if [ "$apt_update_once_done" = 0 ]; then
    apt-get update -y -q
    apt_update_once_done=1
  fi
}
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }
pkg_version()   { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || echo ""; }
# install_file src dst [mode] [owner:group] -> returns 0 if changed, 1 if unchanged
install_file() {
  local src="$1" dst="$2" mode="${3:-0644}" owner="${4:-root:root}"
  [ -f "$src" ] || die "missing source file: $src"
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    return 1
  fi
  install -o "${owner%%:*}" -g "${owner##*:}" -m "$mode" "$src" "$dst"
  log "installed $dst"
  return 0
}
write_if_missing() { # path mode line...
  local path="$1" mode="$2"; shift 2
  if [ ! -f "$path" ]; then
    printf '%s\n' "$@" > "$path"
    chmod "$mode" "$path"
    log "created $path"
  fi
}

# ----------------------------------------------------------------------------
# 1 preflight
# ----------------------------------------------------------------------------
preflight() {
  step "1 preflight"
  [ "$(id -u)" = 0 ] || die "must run as root"
  . /etc/os-release
  if [ "${ID:-}" != "ubuntu" ] || [ "${VERSION_ID:-}" != "24.04" ]; then
    die "expected Ubuntu 24.04, got ${PRETTY_NAME:-unknown}"
  fi
  [ -d "$LAB_SRC" ] || die "LAB_SRC not found: $LAB_SRC (Vagrant file provisioner stages lab/linux-sensor here)"
  local f
  for f in proxy/nginx.conf containers/localstack-compose.yml containers/postgresql-compose.yml \
           containers/localstack-init/01-shadowmatrix-buckets.sh containers/postgres-init/01-shadowmatrix-lab.sh \
           dns/named.conf.options dns/named.conf.local dns/db.shadow.test auditd/shadowmatrix.rules \
           tools/s3get.py tools/postgres-jsonlog-normalizer.py systemd/shadowmatrix-postgres-normalizer.service \
           linux-agent.conf; do
    [ -f "$LAB_SRC/$f" ] || die "missing staged file: $LAB_SRC/$f"
  done
  ip -o -4 addr show | grep -q " $SENSOR_IP/" || die "this host does not own $SENSOR_IP; refusing (contract: sensor is $SENSOR_IP)"
  log "host $(hostname) owns $SENSOR_IP; sources at $LAB_SRC"
}

# ----------------------------------------------------------------------------
# 2 time
# ----------------------------------------------------------------------------
setup_time() {
  step "2 timezone UTC + timesyncd"
  if [ "$(timedatectl show -p Timezone --value)" != "UTC" ]; then
    timedatectl set-timezone UTC
  fi
  systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || warn "systemd-timesyncd could not be enabled"
  timedatectl set-ntp true || true
  timedatectl | sed 's/^/  /'
}

# ----------------------------------------------------------------------------
# 3 lab tree and assets (CONTRACT.md section 3). Files are created only if
#   missing so FIM baselines and hashes stay stable across re-provisioning.
# ----------------------------------------------------------------------------
setup_lab_tree() {
  step "3 lab tree + decoy/control files"
  local d
  for d in fim audit logs/proxy logs/postgres logs/postgres-normalized logs/named inputs results bin state; do
    mkdir -p "$LAB_ROOT/$d"
  done
  chmod 0755 "$LAB_ROOT" "$LAB_ROOT/fim" "$LAB_ROOT/audit" "$LAB_ROOT/logs" "$LAB_ROOT/logs/proxy" \
    "$LAB_ROOT/logs/postgres-normalized" "$LAB_ROOT/results" "$LAB_ROOT/bin" "$LAB_ROOT/state"
  chmod 0750 "$LAB_ROOT/inputs"
  # The normalizer creates events.jsonl; the Wazuh agent must be able to read it.
  touch "$LAB_ROOT/logs/postgres-normalized/events.jsonl"
  chmod 0644 "$LAB_ROOT/logs/postgres-normalized/events.jsonl"

  write_if_missing "$FIM_DECOY" 0644 \
    "SYNTHETIC SHADOWMATRIX DECEPTION ASSET (family W4, FIM)" \
    "File: decoy-payroll-2026.xlsx - this is NOT a spreadsheet and contains no real data." \
    "employee_id,name,salary" \
    "SYN-0001,Synthetic Person A,0" \
    "SYN-0002,Synthetic Person B,0"
  write_if_missing "$FIM_CONTROL" 0644 \
    "SYNTHETIC SHADOWMATRIX CONTROL ASSET (family W4, FIM)" \
    "File: control-notes.txt - non-deception control; never in any CDB list."
  write_if_missing "$AUDIT_DECOY" 0644 \
    "-----BEGIN SYNTHETIC LAB PLACEHOLDER-----" \
    "SHADOWMATRIX DECEPTION ASSET (family W5, auditd) decoy-ssh-backup.key" \
    "This is not a cryptographic key. Synthetic content only." \
    "-----END SYNTHETIC LAB PLACEHOLDER-----"
  write_if_missing "$AUDIT_CONTROL" 0644 \
    "SYNTHETIC SHADOWMATRIX CONTROL ASSET (family W5, auditd)" \
    "File: control-readme.txt - non-deception control; never in any CDB list."
  # Let the vagrant user perform the interactions without sudo.
  chown vagrant:vagrant "$FIM_DECOY" "$FIM_CONTROL" "$AUDIT_DECOY" "$AUDIT_CONTROL" 2>/dev/null || true
  ls -la "$LAB_ROOT/fim" "$LAB_ROOT/audit" | sed 's/^/  /'
}

# ----------------------------------------------------------------------------
# 4 base packages
# ----------------------------------------------------------------------------
AWSCLI_STATE="not-installed"
setup_base_packages() {
  step "4 base packages"
  local want=(ca-certificates curl gnupg jq lsb-release apt-transport-https bind9 bind9utils bind9-dnsutils auditd audispd-plugins postgresql-client python3 openssl iproute2)
  local missing=()
  local p
  for p in "${want[@]}"; do pkg_installed "$p" || missing+=("$p"); done
  if [ "${#missing[@]}" -gt 0 ]; then
    apt_update_once
    apt-get install -y -q --no-install-recommends "${missing[@]}"
  fi
  # awscli: documented choice. The interactions do NOT require it (see
  # tools/s3get.py: an unsigned path-style GET is enough for LocalStack, which
  # does not enforce IAM by default and whose lab objects are public-read).
  # It is installed only when the Ubuntu archive offers it, so the lab never
  # pulls an installer from outside apt.
  case "$INSTALL_AWSCLI" in
    no) AWSCLI_STATE="skipped-by-config" ;;
    yes|auto)
      if pkg_installed awscli; then
        AWSCLI_STATE="installed $(pkg_version awscli)"
      else
        apt_update_once
        local cand
        cand="$(apt-cache policy awscli 2>/dev/null | awk '/Candidate:/{print $2}')"
        if [ -n "$cand" ] && [ "$cand" != "(none)" ]; then
          if apt-get install -y -q --no-install-recommends awscli; then
            AWSCLI_STATE="installed $(pkg_version awscli)"
          else
            AWSCLI_STATE="apt-install-failed"
          fi
        else
          [ "$INSTALL_AWSCLI" = "yes" ] && die "INSTALL_AWSCLI=yes but apt has no awscli candidate"
          AWSCLI_STATE="no-apt-candidate (python3 urllib unsigned path-style requests are used instead)"
        fi
      fi ;;
    *) die "INSTALL_AWSCLI must be auto|yes|no" ;;
  esac
  log "awscli: $AWSCLI_STATE"
}

# ----------------------------------------------------------------------------
# 5 docker-ce pinned to the version resolved on the first run
# ----------------------------------------------------------------------------
setup_docker() {
  step "5 docker-ce (pinned)"
  install -d -m 0755 /etc/apt/keyrings
  if [ ! -s "$DOCKER_KEYRING" ]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o "$DOCKER_KEYRING"
    chmod a+r "$DOCKER_KEYRING"
  fi
  local codename; codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"
  local line="deb [arch=$(dpkg --print-architecture) signed-by=$DOCKER_KEYRING] https://download.docker.com/linux/ubuntu $codename stable"
  if [ ! -f /etc/apt/sources.list.d/docker.list ] || ! grep -qxF "$line" /etc/apt/sources.list.d/docker.list; then
    echo "$line" > /etc/apt/sources.list.d/docker.list
    apt_update_once_done=0
  fi
  apt_update_once

  local ver
  if [ -s "$DOCKER_PIN_FILE" ]; then
    ver="$(cat "$DOCKER_PIN_FILE")"
    log "docker-ce version pinned earlier: $ver"
  else
    ver="$(apt-cache policy docker-ce | awk '/Candidate:/{print $2}')"
    [ -n "$ver" ] && [ "$ver" != "(none)" ] || die "cannot resolve docker-ce candidate version"
    echo "$ver" > "$DOCKER_PIN_FILE"
    log "docker-ce version resolved and RECORDED: $ver -> $DOCKER_PIN_FILE"
  fi
  if [ "$(pkg_version docker-ce)" != "$ver" ]; then
    apt-mark unhold docker-ce docker-ce-cli >/dev/null 2>&1 || true
    apt-get install -y -q --allow-downgrades "docker-ce=$ver" "docker-ce-cli=$ver" containerd.io docker-buildx-plugin docker-compose-plugin
  fi
  apt-mark hold docker-ce docker-ce-cli >/dev/null

  # Default published-port bind address = loopback (defence in depth; the compose
  # files also bind explicitly). No metrics/API listeners.
  local daemon_json='{
  "ip": "127.0.0.1",
  "log-driver": "json-file",
  "log-opts": { "max-size": "20m", "max-file": "3" },
  "live-restore": true
}'
  if [ ! -f /etc/docker/daemon.json ] || [ "$(cat /etc/docker/daemon.json)" != "$daemon_json" ]; then
    install -d -m 0755 /etc/docker
    printf '%s\n' "$daemon_json" > /etc/docker/daemon.json
    systemctl restart docker
    log "wrote /etc/docker/daemon.json and restarted docker"
  fi
  systemctl enable --now docker >/dev/null
  usermod -aG docker vagrant 2>/dev/null || true
  docker version --format 'docker {{.Server.Version}}' | sed 's/^/  /'
  docker compose version | sed 's/^/  /'
}

# ----------------------------------------------------------------------------
# 6 wazuh-agent
# ----------------------------------------------------------------------------
setup_wazuh_agent() {
  step "6 wazuh-agent ${WAZUH_AGENT_PKG_VERSION} + agent config fragment"
  if [ ! -s "$WAZUH_KEYRING" ]; then
    curl -fsSL "$WAZUH_GPG_URL" | gpg --no-default-keyring --keyring gnupg-ring:"$WAZUH_KEYRING" --import
    chmod 644 "$WAZUH_KEYRING"
  fi
  local line="deb [signed-by=$WAZUH_KEYRING] $WAZUH_APT_REPO/ stable main"
  if [ ! -f /etc/apt/sources.list.d/wazuh.list ] || ! grep -qxF "$line" /etc/apt/sources.list.d/wazuh.list; then
    echo "$line" > /etc/apt/sources.list.d/wazuh.list
    apt_update_once_done=0
  fi
  apt_update_once

  if [ "$(pkg_version wazuh-agent)" != "$WAZUH_AGENT_PKG_VERSION" ]; then
    # The WAZUH_* variables are consumed by the package postinst on FIRST install.
    apt-mark unhold wazuh-agent >/dev/null 2>&1 || true
    WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_NAME="$AGENT_NAME" WAZUH_REGISTRATION_SERVER="$MANAGER_IP" \
      apt-get install -y -q --allow-downgrades "wazuh-agent=$WAZUH_AGENT_PKG_VERSION"
  fi
  apt-mark hold wazuh-agent >/dev/null
  log "wazuh-agent package: $(pkg_version wazuh-agent)"

  # Make the manager address / agent name explicit even on re-runs, and apply
  # the fragment between markers (idempotent). Text-based, marker-driven: the
  # file is a sequence of <ossec_config> roots and is not a single XML document.
  python3 - "/var/ossec/etc/ossec.conf" "$LAB_SRC/linux-agent.conf" "$MANAGER_IP" "$AGENT_NAME" <<'PY'
import re, sys, shutil, time
conf, frag_path, manager_ip, agent_name = sys.argv[1:5]
text = open(conf, encoding="utf-8").read()
orig = text
frag = open(frag_path, encoding="utf-8").read()

BEGIN = "<!-- SHADOWMATRIX-AGENT-BEGIN"
END = "<!-- SHADOWMATRIX-AGENT-END -->"
if BEGIN not in frag or END not in frag:
    sys.exit("fragment lacks SHADOWMATRIX-AGENT markers")
block = frag[frag.index(BEGIN):frag.index(END) + len(END)]

# manager address (template placeholder MANAGER_IP if postinst had no env)
text = re.sub(r"<address>\s*MANAGER_IP\s*</address>", "<address>%s</address>" % manager_ip, text)
m = re.search(r"(<client>.*?<server>.*?<address>)([^<]*)(</address>)", text, re.S)
if m and m.group(2).strip() != manager_ip:
    text = text[:m.start(2)] + manager_ip + text[m.end(2):]

# enrollment agent name inside <client>
if re.search(r"<enrollment>", text, re.S):
    if re.search(r"<agent_name>", text):
        text = re.sub(r"<agent_name>[^<]*</agent_name>", "<agent_name>%s</agent_name>" % agent_name, text, count=1)
    else:
        text = re.sub(r"(<enrollment>\s*)", r"\1<agent_name>%s</agent_name>\n      " % agent_name, text, count=1)
else:
    text = re.sub(r"(</server>\s*)", r"\1<enrollment>\n      <enabled>yes</enabled>\n      <agent_name>%s</agent_name>\n    </enrollment>\n    " % agent_name, text, count=1)

# fragment between markers
if BEGIN in text and END in text:
    text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
else:
    text = text.rstrip("\n") + "\n\n" + block + "\n"

# refuse duplicate localfile locations (Wazuh ignores/warns on duplicates)
locs = re.findall(r"<location>\s*([^<]+?)\s*</location>", text)
dups = sorted({l for l in locs if locs.count(l) > 1})
if dups:
    sys.exit("duplicate <location> entries after applying fragment: %s -- remove the stock entries or the fragment's" % dups)

if text != orig:
    shutil.copy2(conf, conf + ".shadowmatrix-bak-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    open(conf, "w", encoding="utf-8").write(text)
    print("ossec.conf updated (backup kept beside it)")
else:
    print("ossec.conf already up to date")
PY
  chown root:wazuh /var/ossec/etc/ossec.conf; chmod 0640 /var/ossec/etc/ossec.conf
  systemctl daemon-reload
  systemctl enable wazuh-agent >/dev/null 2>&1 || true
  systemctl restart wazuh-agent
  log "wazuh-agent restarted (enrols to $MANAGER_IP:1515, reports to $MANAGER_IP:1514 as $AGENT_NAME)"
}

# ----------------------------------------------------------------------------
# 7 auditd
# ----------------------------------------------------------------------------
setup_auditd() {
  step "7 auditd rules"
  install -d -m 0750 /etc/audit/rules.d
  install_file "$LAB_SRC/auditd/shadowmatrix.rules" /etc/audit/rules.d/shadowmatrix.rules 0640 || true
  systemctl enable --now auditd >/dev/null
  augenrules --load >/dev/null
  local n; n="$(auditctl -l | grep -c 'shadowmatrix_read' || true)"
  [ "$n" -ge 2 ] || die "expected 2 audit watches with key shadowmatrix_read, found $n"
  auditctl -l | grep shadowmatrix_read | sed 's/^/  /'
}

# ----------------------------------------------------------------------------
# 8 BIND9
# ----------------------------------------------------------------------------
setup_bind9() {
  step "8 BIND9"
  install -d -m 0755 -o bind -g bind "$LAB_ROOT/logs/named"
  local changed=0 f
  for f in named.conf.options named.conf.local; do
    [ -f "/etc/bind/$f.shadowmatrix-orig" ] || cp -a "/etc/bind/$f" "/etc/bind/$f.shadowmatrix-orig" 2>/dev/null || true
    install_file "$LAB_SRC/dns/$f" "/etc/bind/$f" 0644 root:bind && changed=1
  done
  install_file "$LAB_SRC/dns/db.shadow.test" /etc/bind/db.shadow.test 0644 root:bind && changed=1

  # AppArmor: allow named to write the contract log path.
  local aa=/etc/apparmor.d/local/usr.sbin.named
  install -d -m 0755 /etc/apparmor.d/local
  touch "$aa"
  local rule1="  $LAB_ROOT/logs/named/ rw,"
  local rule2="  $LAB_ROOT/logs/named/** rw,"
  if ! grep -qxF "$rule2" "$aa"; then
    printf '# ShadowMatrix benchmark query log\n%s\n%s\n' "$rule1" "$rule2" >> "$aa"
    apparmor_parser -r /etc/apparmor.d/usr.sbin.named 2>/dev/null || warn "apparmor_parser reload failed (AppArmor may be disabled)"
    changed=1
  fi

  named-checkconf /etc/bind/named.conf
  named-checkzone shadow.test /etc/bind/db.shadow.test | sed 's/^/  /'
  systemctl enable named >/dev/null 2>&1 || true
  if [ "$changed" = 1 ] || ! systemctl is-active --quiet named; then
    systemctl restart named
  fi
  sleep 1
  systemctl is-active --quiet named || die "named is not active"
}

# ----------------------------------------------------------------------------
# 9 PostgreSQL lab secrets: random, 0600, owned by the container's postgres uid
#   so the entrypoint can read them after dropping root. Never printed.
# ----------------------------------------------------------------------------
setup_pg_secrets() {
  step "9 PostgreSQL lab secrets"
  local f
  for f in "$PG_PASSWORD_FILE" "$PG_READER_PASSWORD_FILE"; do
    if [ ! -s "$f" ]; then
      (umask 077; openssl rand -hex 24 > "$f")
      log "generated $f"
    fi
    chown "$PG_ALPINE_UID:$PG_ALPINE_UID" "$f"
    chmod 0600 "$f"
  done
  # pgpass for the interactions (vagrant user), format host:port:db:user:password
  local pgpass="$INPUTS_DIR/pgpass-lab-reader"
  if [ ! -s "$pgpass" ]; then
    (umask 077; printf '127.0.0.1:15432:*:lab_reader:%s\n' "$(cat "$PG_READER_PASSWORD_FILE")" > "$pgpass")
    log "generated $pgpass (PGPASSFILE for lab_reader)"
  fi
  chown vagrant:vagrant "$pgpass"; chmod 0600 "$pgpass"
  # Environment for interactions/run_trials.py (runs as root): w2.sh reads
  # SM_W2_PASSWORD (lab_reader). Source with:  . /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh
  local labenv="$INPUTS_DIR/lab-env.sh"
  (umask 077; printf '# generated by provision.sh - lab-only secrets, never commit\nexport SM_W2_PASSWORD=%q\nexport SM_W2_TABLE=synthetic_records\nexport SM_W2_CONTAINER=shadowmatrix-postgres\nexport SM_W1_PROXY_URL=http://127.0.0.1:18080\nexport SM_W3_SERVER=127.0.0.1\nexport SM_W3_PORT=1053\n' "$(cat "$PG_READER_PASSWORD_FILE")" > "$labenv")
  chown root:root "$labenv"; chmod 0600 "$labenv"
  # inputs dir must be traversable by the container uid and vagrant
  chmod 0751 "$INPUTS_DIR"
  # postgres inside the container must own the log dir; 0755 keeps it readable.
  install -d -m 0755 -o "$PG_ALPINE_UID" -g "$PG_ALPINE_UID" "$LAB_ROOT/logs/postgres"
}

# ----------------------------------------------------------------------------
# 10 compose stacks
# ----------------------------------------------------------------------------
setup_compose() {
  step "10 compose stacks (LocalStack+proxy, PostgreSQL)"
  chmod +x "$LAB_SRC/containers/localstack-init/"*.sh "$LAB_SRC/containers/postgres-init/"*.sh
  install -d -m 0755 "$LAB_ROOT/logs/proxy"
  docker compose -p shadowmatrix-localstack -f "$COMPOSE_LOCALSTACK" up -d --wait --wait-timeout 300
  docker compose -p shadowmatrix-postgresql -f "$COMPOSE_POSTGRES" up -d --wait --wait-timeout 180
  docker compose -p shadowmatrix-localstack -f "$COMPOSE_LOCALSTACK" ps | sed 's/^/  /'
  docker compose -p shadowmatrix-postgresql -f "$COMPOSE_POSTGRES" ps | sed 's/^/  /'
}

# ----------------------------------------------------------------------------
# 10b W2 PostgreSQL jsonlog normalizer (rename timestamp -> postgresql_timestamp)
#     The original jsonlog is left untouched for provenance; the Wazuh agent
#     monitors only the normalized file (config/agents/linux-agent.conf).
# ----------------------------------------------------------------------------
NORMALIZER_BIN="$LAB_ROOT/bin/postgres-jsonlog-normalizer.py"
NORMALIZER_UNIT="/etc/systemd/system/shadowmatrix-postgres-normalizer.service"
setup_normalizer() {
  step "10b W2 postgres jsonlog normalizer"
  install_file "$LAB_SRC/tools/postgres-jsonlog-normalizer.py" "$NORMALIZER_BIN" 0755 root:root || true
  install_file "$LAB_SRC/systemd/shadowmatrix-postgres-normalizer.service" "$NORMALIZER_UNIT" 0644 root:root || true
  systemctl daemon-reload
  systemctl enable shadowmatrix-postgres-normalizer >/dev/null 2>&1 || true
  systemctl restart shadowmatrix-postgres-normalizer
  # Wait for the service to create its output file (it does so on startup).
  local t=0
  while [ "$t" -lt 30 ] && [ ! -f "$LAB_ROOT/logs/postgres-normalized/events.jsonl" ]; do
    sleep 1; t=$((t+1))
  done
  systemctl is-active --quiet shadowmatrix-postgres-normalizer || die "normalizer service is not active"
  log "normalizer active; output $LAB_ROOT/logs/postgres-normalized/events.jsonl"
}

# ----------------------------------------------------------------------------
# 11 tools
# ----------------------------------------------------------------------------
setup_tools() {
  step "11 helper tools"
  install_file "$LAB_SRC/tools/s3get.py" "$LAB_ROOT/bin/s3get.py" 0755 || true
}

# ----------------------------------------------------------------------------
# 12 versions
# ----------------------------------------------------------------------------
record_versions() {
  step "12 versions -> $VERSIONS_JSON"
  local img_ls img_ng img_pg
  img_ls="$(docker image inspect --format '{{index .RepoDigests 0}}' localstack/localstack:4.14.0 2>/dev/null || echo unknown)"
  img_ng="$(docker image inspect --format '{{index .RepoDigests 0}}' nginx:1.27-alpine 2>/dev/null || echo unknown)"
  img_pg="$(docker image inspect --format '{{index .RepoDigests 0}}' postgres:16-alpine 2>/dev/null || echo unknown)"
  V_PG_SERVER="$(docker exec shadowmatrix-postgres postgres --version 2>/dev/null || echo unknown)" \
  V_LOCALSTACK="$(curl -fsS http://127.0.0.1:4566/_localstack/info 2>/dev/null | jq -r '.version // "unknown"' 2>/dev/null || echo unknown)" \
  V_NGINX="$(docker exec shadowmatrix-localstack-proxy nginx -v 2>&1 | sed 's#^nginx version: ##' || echo unknown)" \
  V_DOCKER="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)" \
  V_DOCKER_PKG="$(pkg_version docker-ce)" V_DOCKER_PIN="$(cat "$DOCKER_PIN_FILE" 2>/dev/null || echo unknown)" \
  V_COMPOSE="$(docker compose version --short 2>/dev/null || echo unknown)" \
  V_BIND_PKG="$(pkg_version bind9)" V_BIND="$(named -v 2>/dev/null || echo unknown)" \
  V_AUDITD="$(pkg_version auditd)" V_WAZUH="$(pkg_version wazuh-agent)" \
  V_PSQL="$(pkg_version postgresql-client)" V_PY="$(python3 --version 2>&1)" \
  V_AWSCLI="$AWSCLI_STATE" V_KERNEL="$(uname -r)" V_OS="$(. /etc/os-release && echo "$PRETTY_NAME")" \
  IMG_LS="$img_ls" IMG_NG="$img_ng" IMG_PG="$img_pg" MANAGER_IP="$MANAGER_IP" SENSOR_IP="$SENSOR_IP" AGENT_NAME="$AGENT_NAME" \
  python3 - "$VERSIONS_JSON" <<'PY'
import json, os, sys, datetime
e = os.environ
doc = {
  "recordedAtUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
  "host": {"hostname": os.uname().nodename, "os": e["V_OS"], "kernel": e["V_KERNEL"], "sensorIp": e["SENSOR_IP"], "managerIp": e["MANAGER_IP"]},
  "wazuhAgent": {"package": e["V_WAZUH"], "agentName": e["AGENT_NAME"]},
  "docker": {"server": e["V_DOCKER"], "package": e["V_DOCKER_PKG"], "pinnedVersion": e["V_DOCKER_PIN"], "composePlugin": e["V_COMPOSE"]},
  "images": {
    "localstack/localstack:4.14.0": e["IMG_LS"],
    "nginx:1.27-alpine": e["IMG_NG"],
    "postgres:16-alpine": e["IMG_PG"]},
  "localstack": {"reportedVersion": e["V_LOCALSTACK"]},
  "nginx": {"reportedVersion": e["V_NGINX"]},
  "postgres": {"server": e["V_PG_SERVER"], "clientPackage": e["V_PSQL"]},
  "bind9": {"package": e["V_BIND_PKG"], "named": e["V_BIND"]},
  "auditd": {"package": e["V_AUDITD"]},
  "python3": e["V_PY"],
  "awscli": e["V_AWSCLI"],
}
json.dump(doc, open(sys.argv[1], "w"), indent=2, sort_keys=True)
print(json.dumps(doc, indent=2, sort_keys=True))
PY
  chmod 0644 "$VERSIONS_JSON"
}

# ----------------------------------------------------------------------------
# 13 self-check (fails the provisioning on any violation)
# ----------------------------------------------------------------------------
self_check() {
  step "13 self-check"
  local fail=0

  # 13a listeners: every socket must be on loopback or the lab address, except
  # ports explicitly allowed on any interface (sshd for Vagrant, DHCP client).
  log "listeners (ss -lntup):"
  local offenders=""
  while read -r netid state rq sq local peer rest; do
    [ -n "$local" ] || continue
    local addr="${local%:*}" port="${local##*:}"
    addr="${addr%%%*}"   # strip %iface suffix
    case " $SM_LISTENER_ALLOW_PORTS " in *" $port "*) continue ;; esac
    case "$addr" in
      127.0.0.1|127.0.0.53|127.0.0.54|"[::1]"|"$SENSOR_IP") ;;
      *) offenders="$offenders
    $netid $local ${rest:-}" ;;
    esac
  done < <(ss -H -lntup 2>/dev/null)
  if [ -n "$offenders" ]; then
    warn "listeners outside 127.0.0.1/$SENSOR_IP (allowed any-interface ports: $SM_LISTENER_ALLOW_PORTS):$offenders"
    fail=1
  else
    log "  OK: all listeners on loopback or $SENSOR_IP (any-interface ports allowed: $SM_LISTENER_ALLOW_PORTS)"
  fi

  # 13b decoy/control files
  local f
  for f in "$FIM_DECOY" "$FIM_CONTROL" "$AUDIT_DECOY" "$AUDIT_CONTROL"; do
    if [ -f "$f" ]; then log "  OK: $f"; else warn "missing asset file $f"; fail=1; fi
  done

  # 13c auditd
  if [ "$(auditctl -l | grep -c shadowmatrix_read || true)" -ge 2 ]; then log "  OK: auditd watches loaded"; else warn "auditd watches missing"; fail=1; fi

  # 13d BIND: neutral probe name (neither decoy nor control) so no trial-like
  # query-log line is produced during provisioning.
  local ans; ans="$(dig +short +time=3 +tries=1 @127.0.0.1 -p 1053 ns1.shadow.test A 2>/dev/null || true)"
  if [ "$ans" = "$SENSOR_IP" ]; then log "  OK: BIND answers ns1.shadow.test -> $ans"; else warn "BIND probe failed (got '$ans')"; fail=1; fi
  sleep 1
  if [ -s "$LAB_ROOT/logs/named/query.log" ] && grep -q "ns1.shadow.test" "$LAB_ROOT/logs/named/query.log"; then
    log "  OK: query.log written: $(tail -n1 "$LAB_ROOT/logs/named/query.log")"
  else warn "query.log missing or probe not logged"; fail=1; fi

  # 13e LocalStack via proxy: neutral path (/_localstack/health), then check the
  # JSON access log gained a line carrying the sensor constant.
  local before after
  before="$(wc -l < "$LAB_ROOT/logs/proxy/access.json" 2>/dev/null || echo 0)"
  if curl -fsS -m 10 http://127.0.0.1:18080/_localstack/health >/dev/null; then log "  OK: proxy -> LocalStack health"; else warn "proxy/LocalStack health probe failed"; fail=1; fi
  sleep 1
  after="$(wc -l < "$LAB_ROOT/logs/proxy/access.json" 2>/dev/null || echo 0)"
  if [ "$after" -gt "$before" ] && tail -n1 "$LAB_ROOT/logs/proxy/access.json" | jq -e '.shadowmatrix_sensor == "localstack_proxy_json" and (.request_path|type) == "string"' >/dev/null; then
    log "  OK: access.json line: $(tail -n1 "$LAB_ROOT/logs/proxy/access.json")"
  else warn "access.json did not gain a valid JSON line"; fail=1; fi
  # buckets exist (through the proxy, HEAD-like GET on the bucket root is neutral)
  local b code
  for b in shadowmatrix-finance-decoy shadowmatrix-public-assets; do
    code="$(curl -s -o /dev/null -m 10 -w '%{http_code}' "http://127.0.0.1:18080/$b?max-keys=0")"
    if [ "$code" = "200" ]; then log "  OK: bucket $b reachable (HTTP $code)"; else warn "bucket $b probe HTTP $code"; fail=1; fi
  done
  # both W1 OBJECTS exist and are readable anonymously through the proxy (object-level
  # HEAD; the ready hook may have failed silently). This is pre-window provisioning
  # traffic: it lands in access.json before any calibration/measured window and the
  # ruleset is not yet deployed at provisioning time.
  local obj
  for obj in shadowmatrix-finance-decoy/acquisition-plan.pdf shadowmatrix-public-assets/readme.txt; do
    code="$(curl -s -o /dev/null -m 10 -I -w '%{http_code}' "http://127.0.0.1:18080/$obj")"
    if [ "$code" = "200" ]; then log "  OK: object /$obj readable (HTTP $code)"; else warn "object /$obj HEAD returned HTTP $code (w1.sh needs 200; check: docker logs shadowmatrix-localstack | grep init)"; fail=1; fi
  done

  # 13f PostgreSQL: neutral probe (maintenance db, superuser) + jsonlog present
  if PGPASSWORD="$(cat "$PG_PASSWORD_FILE")" psql -h 127.0.0.1 -p 15432 -U postgres -d postgres -Atc 'select 1' 2>/dev/null | grep -qx 1; then
    log "  OK: PostgreSQL answers on 127.0.0.1:15432"
  else warn "PostgreSQL probe failed"; fail=1; fi
  sleep 1
  if ls "$LAB_ROOT"/logs/postgres/postgresql-*.json >/dev/null 2>&1 && tail -n1 "$(ls -t "$LAB_ROOT"/logs/postgres/postgresql-*.json | head -n1)" | jq -e '.dbname // .message' >/dev/null 2>&1; then
    log "  OK: jsonlog present: $(ls -t "$LAB_ROOT"/logs/postgres/postgresql-*.json | head -n1)"
  else warn "PostgreSQL jsonlog file missing or not JSON"; fail=1; fi
  # 13f-bis normalized output: the service must be active and the probe's records
  # must have been rewritten with postgresql_timestamp and no top-level timestamp.
  if systemctl is-active --quiet shadowmatrix-postgres-normalizer; then
    log "  OK: shadowmatrix-postgres-normalizer active"
  else warn "shadowmatrix-postgres-normalizer is not active"; fail=1; fi
  local norm="$LAB_ROOT/logs/postgres-normalized/events.jsonl" nt=0
  while [ "$nt" -lt 15 ]; do
    if [ -s "$norm" ] && grep -q '"postgresql_timestamp"' "$norm"; then break; fi
    sleep 1; nt=$((nt+1))
  done
  if [ -s "$norm" ] && grep -q '"postgresql_timestamp"' "$norm"; then
    log "  OK: normalized output present with postgresql_timestamp"
  else warn "normalized output missing or lacks postgresql_timestamp: $norm"; fail=1; fi
  if [ -s "$norm" ] && jq -e 'has("timestamp")' "$norm" >/dev/null 2>&1; then
    warn "normalized output still contains a top-level timestamp field"; fail=1
  else
    log "  OK: normalized output has no top-level timestamp field"
  fi
  for f in "$PG_PASSWORD_FILE" "$PG_READER_PASSWORD_FILE"; do
    [ "$(stat -c '%a' "$f")" = "600" ] || { warn "$f is not 0600"; fail=1; }
  done

  # 13g Wazuh agent connected within 120 s
  local t=0 status=""
  while [ "$t" -lt "$AGENT_CONNECT_TIMEOUT_S" ]; do
    status="$(grep -oP "^status='\K[^']+" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null || true)"
    [ "$status" = "connected" ] && break
    sleep 5; t=$((t+5))
  done
  if [ "$status" = "connected" ]; then
    log "  OK: wazuh-agent connected to $MANAGER_IP after <= ${t}s"
  elif [ "$SM_REQUIRE_AGENT_CONNECTED" = "1" ]; then
    warn "wazuh-agent not connected within ${AGENT_CONNECT_TIMEOUT_S}s (status='$status'); last log lines:"; tail -n 5 /var/ossec/logs/ossec.log >&2 || true
    fail=1
  else
    warn "wazuh-agent not connected (status='$status'); tolerated because SM_REQUIRE_AGENT_CONNECTED=0"
  fi

  [ -s "$VERSIONS_JSON" ] || { warn "missing $VERSIONS_JSON"; fail=1; }

  if [ "$fail" != 0 ]; then
    die "self-check FAILED (see warnings above)"
  fi
  log "self-check PASSED"
}

# ----------------------------------------------------------------------------
main() {
  if [ "$SM_ONLY_SELFCHECK" = "1" ]; then
    preflight
    AWSCLI_STATE="$(pkg_installed awscli && echo "installed $(pkg_version awscli)" || echo "not-installed")"
    self_check
    exit 0
  fi
  preflight
  setup_time
  setup_lab_tree
  setup_base_packages
  setup_docker
  setup_wazuh_agent
  setup_auditd
  setup_bind9
  setup_pg_secrets
  setup_compose
  setup_normalizer
  setup_tools
  record_versions
  self_check
  log "provisioning complete: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
main "$@"
