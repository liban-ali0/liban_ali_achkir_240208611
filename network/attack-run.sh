#!/usr/bin/env bash
# Runs the cases of tools.AttackClient in the netns profile, each from the
# position its attacker holds. In the dev profile one process plays every
# position; here the positions are different namespaces and different OS
# users, so one process cannot, and "AttackClient all" on the host would
# only show that the host is not inside the zones.
#
#   sudo network/attack-run.sh <case>|all|list [hardened|baseline] [--dry-run]
#
# position   where and as whom the case runs                      cases
# wan        on the host (WAN bridge, 10.50.0.254) as the user    resident-as-officer resident-reads-other
#            who called sudo, with the client files of            sqli-login sqli-target xsrf-origin
#            "wan-client.sh setup"                                double-spend-retry crypto-txref-reuse
# dmz        in the banking sandbox (sc-dmz, user sc-banking,     forged-signature replay stale-timestamp
#            run/banking): the compromised banking host           future-timestamp sequence-rewind out-of-scope
#                                                                 stolen-token-other-key
#                                                                 command-injection-target oversize-body
# sandbox    in the crypto sandbox (sc-sandbox, user sc-crypto,   crypto-to-city
#            run/crypto): the provider's code broke out
# sandbox+   in sc-sandbox as the user who called sudo, on copies  crypto-forged-metrics
#            of run/crypto/metrics.key (the attacker's material)
#            and of run/monitor/metrics.csv (the auditor's view of
#            the rejection, kept fresh while the case runs)
# auditor    on the host as the user who called sudo, on copies   audit-tamper
#            of the audit log, the witness's checkpoints.log and
#            the public keys
#
# No program is run as root against files a service user can write. Root only
# makes the copies, and reads each source with the one identity expected to
# own it (lib.sh, cat_as): the directory must be the real one, the file a
# regular file of that identity; links, and files of root or of anyone else,
# are refused. The copies lie in evidence/phase6/raw/, owned by the caller.
#
# Each case prints BLOCKED or NOT BLOCKED with the server's reply and, where
# the city audited the rejection, the audit index. Exit status 1 if any case
# was not blocked. Capture alongside (network/capture.sh) for the pcap.
#
# SC_PLAIN=1 runs the dmz and sandbox cases with "ip netns exec" as the
# calling user instead of inside the systemd sandbox. It exists for the
# rootless rehearsal, where there is no systemd and one user owns every
# file, and is refused once run/ has been handed to the service users,
# because it would then run a program as root on their files.
set -uo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

declare -A POSITION=(
  [resident-as-officer]=wan [resident-reads-other]=wan [sqli-login]=wan [sqli-target]=wan
  [xsrf-origin]=wan [double-spend-retry]=wan [crypto-txref-reuse]=wan
  [forged-signature]=dmz [replay]=dmz [stale-timestamp]=dmz [future-timestamp]=dmz [sequence-rewind]=dmz
  [out-of-scope]=dmz [stolen-token-other-key]=dmz [command-injection-target]=dmz [oversize-body]=dmz
  [crypto-to-city]=sandbox [crypto-forged-metrics]=sandbox+ [audit-tamper]=auditor
)
ORDER=(forged-signature replay stale-timestamp future-timestamp sequence-rewind out-of-scope stolen-token-other-key
       resident-as-officer resident-reads-other sqli-login sqli-target command-injection-target oversize-body
       xsrf-origin crypto-to-city crypto-forged-metrics audit-tamper double-spend-retry crypto-txref-reuse)

WHAT=
PROFILE=hardened
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage ;;
    hardened|baseline) PROFILE=$a ;;
    *) [ -z "$WHAT" ] || usage; WHAT=$a ;;
  esac
done
[ -n "$WHAT" ] || usage
if [ "$WHAT" = list ]; then
  for c in "${ORDER[@]}"; do printf '%-26s %s\n' "$c" "${POSITION[$c]}"; done
  exit 0
fi
if [ "$WHAT" != all ] && [ -z "${POSITION[$WHAT]:-}" ]; then echo "Unknown case: $WHAT (try: $0 list)" >&2; exit 2; fi
need_root
need_tools ip java setpriv realpath stat

P=$SC_PROJECT
PLAIN=${SC_PLAIN:-0}
if [ "$PLAIN" = 1 ] && [ "$(stat -c %u "$P/run/banking" 2>/dev/null)" != "$(stat -c %u "$P/run" 2>/dev/null)" ]; then
  die "SC_PLAIN=1 is for an unprepared run/ only (run/banking belongs to a service user here)"
fi
if [ "$PROFILE" = baseline ]; then CONF=config/netns-baseline.properties; else CONF=config/netns.properties; fi
H2=$(cd "$P" && find lib -maxdepth 1 -name 'h2-*.jar' 2>/dev/null | sort | head -n 1)
JAVA_BIN=${JAVA:-$(command -v java || echo java)}
JCMD=("$JAVA_BIN" -Xmx256m "${SC_JVM_OPTS[@]}" -cp "out/main:$H2" tr.smartcity.tools.AttackClient)
cd "$P" || exit 1

if [ "$DRY_RUN" = 0 ]; then
  [ -f "$SC_CLIENT_DIR/client.properties" ] || die "no $SC_CLIENT_DIR/client.properties: run sudo network/wan-client.sh setup $PROFILE first"
fi

# ---- copies for the two cases that need files of more than one service ----
AUDIT_DIR=$SC_PROJECT/evidence/phase6/raw/auditor
VIEW_DIR=$SC_PROJECT/evidence/phase6/raw/sandbox-view
REFRESH_PID=

# put <file>: standard input to a new file, written as the calling user.
put() { as_caller sh -c 'umask 077; cat > "$1.part" && mv "$1.part" "$1"' sh "$1"; }
# copy_as <identity> <source below run/> <destination>; the subshell keeps a refusal from ending this script.
copy_as() { ( cat_as "$1" "$SC_PROJECT/$2" ) | put "$3" && [ -s "$3" ]; }

fresh_dir() {
  [ ! -L "$SC_PROJECT/evidence" ] && [ ! -L "$SC_PROJECT/evidence/phase6" ] && [ ! -L "$SC_PROJECT/evidence/phase6/raw" ] || return 1
  as_caller rm -rf "$1" && as_caller mkdir -p "$@"
}

# What audit-tamper reads: the city's log, the witness's store, the public keys.
auditor_copy() {
  local f
  fresh_dir "$AUDIT_DIR" "$AUDIT_DIR/city" "$AUDIT_DIR/monitor/witness" "$AUDIT_DIR/pub" || return 1
  copy_as sc-city run/city/audit.log "$AUDIT_DIR/city/audit.log" || return 1
  # Exactly the files the witness is known to write, by name: no directory listing is trusted.
  copy_as sc-monitor run/monitor/witness/checkpoints.log "$AUDIT_DIR/monitor/witness/checkpoints.log" || return 1
  if [ -e "$SC_PROJECT/run/monitor/witness/conflicts.log" ] || [ -L "$SC_PROJECT/run/monitor/witness/conflicts.log" ]; then
    copy_as sc-monitor run/monitor/witness/conflicts.log "$AUDIT_DIR/monitor/witness/conflicts.log" || return 1
  fi
  for f in authority city-audit city-receipt; do
    copy_as root "run/pub/$f.pub" "$AUDIT_DIR/pub/$f.pub" || return 1
  done
  sed -e '/^#/d' -e "s|^runDir=.*|runDir=$AUDIT_DIR|" "$CONF" | put "$AUDIT_DIR/auditor.properties"
}

# What crypto-forged-metrics reads: the sandbox's own metrics key, and the
# monitor's one-second log, which must stay current while the case waits for
# the rejected count to rise. A background loop re-copies it, each time under
# the monitor's identity and each time through the same checks.
sandbox_view_copy() {
  fresh_dir "$VIEW_DIR" "$VIEW_DIR/crypto" "$VIEW_DIR/monitor" || return 1
  copy_as sc-crypto run/crypto/metrics.key "$VIEW_DIR/crypto/metrics.key" || return 1
  copy_as sc-monitor run/monitor/metrics.csv "$VIEW_DIR/monitor/metrics.csv" || return 1
  sed -e '/^#/d' -e "s|^runDir=.*|runDir=$VIEW_DIR|" "$CONF" | put "$VIEW_DIR/sandbox.properties" || return 1
  ( while sleep 0.3; do copy_as sc-monitor run/monitor/metrics.csv "$VIEW_DIR/monitor/metrics.csv" 2>/dev/null || true; done ) &
  REFRESH_PID=$!
}
stop_refresh() { if [ -n "$REFRESH_PID" ]; then kill "$REFRESH_PID" 2>/dev/null; wait "$REFRESH_PID" 2>/dev/null; REFRESH_PID=; fi; }
trap stop_refresh EXIT

# Prefix that runs a command as the calling user (nothing when there is no sudo caller).
CALLER=()
if [ -n "${SUDO_UID:-}" ]; then
  CALLER=(setpriv --reuid="$SUDO_UID" --regid="${SUDO_GID:-$SUDO_UID}" --init-groups --inh-caps=-all --bounding-set=-all --)
fi

run_case() {
  local c=$1 pos=${POSITION[$1]} cmd
  case "$pos" in
    wan)
      cmd=("${CALLER[@]}" "${JCMD[@]}" --config "$SC_CLIENT_DIR/client.properties" "$c") ;;
    dmz)
      if [ "$PLAIN" = 1 ]; then cmd=(ip netns exec sc-dmz "${JCMD[@]}" --config "$CONF" "$c")
      else cmd=("$SC_NET_DIR/sandbox-run.sh" exec banking "$PROFILE" -- "${JCMD[@]}" --config "$CONF" "$c"); fi ;;
    sandbox)
      if [ "$PLAIN" = 1 ]; then cmd=(ip netns exec sc-sandbox "${JCMD[@]}" --config "$CONF" "$c")
      else cmd=("$SC_NET_DIR/sandbox-run.sh" exec crypto "$PROFILE" -- "${JCMD[@]}" --config "$CONF" "$c"); fi ;;
    sandbox+)
      if [ "$DRY_RUN" = 0 ]; then sandbox_view_copy || { stop_refresh; echo "NO RESULT    $c (a source file was refused, see above)"; FAILED+=("$c"); return 0; }; fi
      cmd=(ip netns exec sc-sandbox "${CALLER[@]}" "${JCMD[@]}" --config "$VIEW_DIR/sandbox.properties" "$c") ;;
    auditor)
      if [ "$DRY_RUN" = 0 ]; then auditor_copy || { echo "NO RESULT    $c (a source file was refused, see above)"; FAILED+=("$c"); return 0; }; fi
      cmd=("${CALLER[@]}" "${JCMD[@]}" --config "$AUDIT_DIR/auditor.properties" "$c") ;;
  esac
  printf '# %-26s position %-9s cmd:' "$c" "$pos"; printf ' %q' "${cmd[@]}" | sed "s|$P/||g"; printf '\n'
  [ "$DRY_RUN" = 1 ] && return 0
  local out
  out=$("${cmd[@]}" 2>&1)
  stop_refresh
  # The case's own report line; anything else (a stack trace, a refusal to start) is shown in full.
  if grep -qE '^(BLOCKED|NOT BLOCKED) ' <<< "$out"; then
    grep -E '^(BLOCKED|NOT BLOCKED) ' <<< "$out"
    if grep -q '^BLOCKED ' <<< "$out"; then BLOCKED=$((BLOCKED + 1)); else FAILED+=("$c"); fi
  else
    echo "NO RESULT    $c"; head -n 12 <<< "$out" | sed 's/^/    /'
    FAILED+=("$c")
  fi
}

BLOCKED=0
FAILED=()
echo "attack-run: profile $PROFILE, $(date -Is)"
if [ "$WHAT" = all ]; then CASES=("${ORDER[@]}"); else CASES=("$WHAT"); fi
for c in "${CASES[@]}"; do run_case "$c"; done
[ "$DRY_RUN" = 1 ] && exit 0
echo
echo "SUMMARY: $BLOCKED of ${#CASES[@]} blocked${FAILED[*]:+; not blocked or no result: ${FAILED[*]}}"
[ ${#FAILED[@]} -eq 0 ] || exit 1
