#!/usr/bin/env bash
#
# docker-public-firewall — close Docker-published ports to the public internet.
#
# Docker publishes ports on 0.0.0.0 and bypasses ufw/INPUT, so an ordinary
# firewall cannot touch them. This inserts DROP rules into the DOCKER-USER
# iptables chain (the chain Docker reserves for user rules), scoped to the
# public NIC — the internet is blocked, while loopback (the host reverse
# proxy on 127.0.0.1) and container-to-container traffic are left untouched.
#
# Declarative + idempotent: each run computes the full new ruleset, then
# replaces our previous rules in a single iptables-restore --noflush
# transaction. Rules are tagged with --comment "docker-public-firewall" so
# the flush is exact (it only touches rules this script added) and so they
# are self-documenting in `iptables -nvL DOCKER-USER`.
#
#   ports       ./ports.txt                       (override: PORTS_FILE=/path)
#   public NIC  auto-detected from the default route (override: IFACE=ethX)
#   format      one per line — "<port>" or "<port>/<tcp|udp>" (default tcp)

set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PORTS_FILE="${PORTS_FILE:-$SCRIPT_DIR/ports.txt}"
IFACE="${IFACE:-$(ip route show default 2>/dev/null | awk '/^default/{print $5; exit}')}"
COMMENT="docker-public-firewall"

log() { echo "[docker-public-firewall] $*"; }
die() { echo "[docker-public-firewall] ERROR: $*" >&2; exit 1; }

[ -n "$IFACE" ]      || die "could not detect the public NIC — re-run with IFACE=<iface>"
[ -r "$PORTS_FILE" ] || die "ports file not readable: $PORTS_FILE"
iptables -nL DOCKER-USER >/dev/null 2>&1 \
  || die "DOCKER-USER chain missing — is Docker running? (run this After=docker.service)"

# IPv6 is firewalled too, but only if Docker manages ip6tables (it does on an
# IPv6-enabled host — and this server has a public v6 address).
families=(iptables)
if command -v ip6tables >/dev/null 2>&1 && ip6tables -nL DOCKER-USER >/dev/null 2>&1; then
  families+=(ip6tables)
else
  log "WARN: ip6tables / DOCKER-USER unavailable — IPv6 is NOT being firewalled"
fi

# Parse + validate ports.txt up-front, so a bad line aborts before we touch
# iptables. SPECS holds "<port>/<proto>" entries.
SPECS=()
lineno=0
while read -r raw _ || [ -n "${raw:-}" ]; do
  lineno=$((lineno + 1))
  raw="${raw%$'\r'}"                                         # tolerate CRLF
  [ -z "$raw" ] && continue                                  # blank line
  case "$raw" in \#*) continue ;; esac                       # comment line

  port="${raw%%/*}"
  proto="tcp"
  case "$raw" in *"/"*) proto="${raw#*/}" ;; esac

  case "$port" in
    ""|*[!0-9]*) log "skip (line $lineno): '$raw' — port not a number"; continue ;;
  esac
  if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    log "skip (line $lineno): port $port out of range 1-65535"; continue
  fi
  case "$proto" in
    tcp|udp) ;;
    *) log "skip (line $lineno): proto '$proto' — must be tcp or udp"; continue ;;
  esac

  SPECS+=("$port/$proto")
done < "$PORTS_FILE"

# Deduplicate SPECS using an associative array
declare -A _seen
_deduped=()
for spec in "${SPECS[@]}"; do
  [[ -z "${_seen[$spec]:-}" ]] && { _seen[$spec]=1; _deduped+=("$spec"); }
done
SPECS=("${_deduped[@]}")
unset _seen _deduped

# Apply one address family atomically: in a single iptables-restore --noflush
# transaction, delete all rules previously tagged with our comment and insert
# the new ruleset. Either the whole swap lands or nothing does — there is no
# window where the host is partially firewalled.
apply() {
  local ipt="$1" restore="${1}-restore"
  local payload spec port proto deletions

  deletions="$("$ipt"-save -t filter 2>/dev/null \
    | awk -v c="$COMMENT" '
        $0 ~ "^-A DOCKER-USER .*--comment " c {
          sub(/^-A/, "-D"); print
        }')"

  payload="*filter"$'\n'
  [ -n "$deletions" ] && payload+="$deletions"$'\n'
  for spec in ${SPECS[@]+"${SPECS[@]}"}; do
    port="${spec%/*}"
    proto="${spec#*/}"
    payload+="-I DOCKER-USER -i $IFACE -p $proto -m conntrack --ctorigdstport $port"
    payload+=" -m comment --comment \"$COMMENT\" -j DROP"$'\n'
  done
  payload+="COMMIT"$'\n'

  printf '%s' "$payload" | "$restore" --noflush
}

log "public NIC : $IFACE"
log "ports file : $PORTS_FILE"

for ipt in "${families[@]}"; do apply "$ipt"; done

log "done — ${#SPECS[@]} port(s) firewalled (${families[*]})"
