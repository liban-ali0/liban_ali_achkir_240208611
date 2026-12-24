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
# sandbox+   in sc-sandbox as root with every capability but     crypto-forged-metrics
#            "read any file" removed. The attack uses only
#            run/crypto; reading run/monitor/metrics.csv to see
#            the rejection is the auditor's part and needs it
# auditor    on the host as the user who called sudo, on copies   audit-tamper
#            of the audit log, the witness directory and the
#            public keys. Root makes the copies, reading each
#            file with the identity of its owner
#
# Files in run/<service> are written by service users. Root refuses them
# when they are symbolic links and does not open them itself (lib.sh).
#
# Each case prints BLOCKED or NOT BLOCKED with the server's reply and, where
# the city audited the rejection, the audit index. Exit status 1 if any case
# was not blocked. Capture alongside (network/capture.sh) for the pcap.
#
# SC_PLAIN=1 runs the dmz and sandbox cases with "ip netns exec" as the
# calling user instead of inside the systemd sandbox (used by the rootless
# rehearsal, where there is no systemd and one user owns every file).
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
need_tools ip java

P=$SC_PROJECT
PLAIN=${SC_PLAIN:-0}
if [ "$PROFILE" = baseline ]; then CONF=config/netns-baseline.properties; else CONF=config/netns.properties; fi
H2=$(cd "$P" && find lib -maxdepth 1 -name 'h2-*.jar' 2>/dev/null | sort | head -n 1)
JAVA_BIN=${JAVA:-$(command -v java || echo java)}
JCMD=("$JAVA_BIN" -Xmx256m "${SC_JVM_OPTS[@]}" -cp "out/main:$H2" tr.smartcity.tools.AttackClient)
cd "$P" || exit 1

if [ "$DRY_RUN" = 0 ]; then
  [ -f "$SC_CLIENT_DIR/client.properties" ] || die "no $SC_CLIENT_DIR/client.properties: run sudo network/wan-client.sh setup $PROFILE first"
fi

# Copies what the audit-tamper case reads into a directory of the calling
# user: each source is refused if it is a link and read as its owner.
AUDIT_DIR=$SC_PROJECT/evidence/phase6/raw/auditor
auditor_copy() {
  local f
  as_caller rm -rf "$AUDIT_DIR"
  as_caller mkdir -p "$AUDIT_DIR/city" "$AUDIT_DIR/monitor/witness" "$AUDIT_DIR/pub" || return 1
  put() { as_caller sh -c 'umask 077; cat > "$1"' sh "$1"; }
  ( cat_as_owner run/city/audit.log ) | put "$AUDIT_DIR/city/audit.log" || return 1
  for f in run/monitor/witness/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$(basename "$f")" in *[!A-Za-z0-9._-]*) continue;; esac
    ( cat_as_owner "$f" ) | put "$AUDIT_DIR/monitor/witness/$(basename "$f")" || return 1
  done
  for f in run/pub/*.pub; do ( cat_as_owner "$f" ) | put "$AUDIT_DIR/pub/$(basename "$f")" || return 1; done
  sed -e '/^#/d' -e "s|^runDir=.*|runDir=$AUDIT_DIR|" "$CONF" | put "$AUDIT_DIR/auditor.properties"
  [ -s "$AUDIT_DIR/city/audit.log" ]
}

run_case() {
  local c=$1 pos=${POSITION[$1]} cmd
  case "$pos" in
    wan)
      cmd=("${JCMD[@]}" --config "$SC_CLIENT_DIR/client.properties" "$c")
      if [ -n "${SUDO_UID:-}" ]; then
        cmd=(setpriv --reuid="$SUDO_UID" --regid="${SUDO_GID:-$SUDO_UID}" --init-groups --inh-caps=-all --bounding-set=-all -- "${cmd[@]}")
      fi ;;
    dmz)
      if [ "$PLAIN" = 1 ]; then cmd=(ip netns exec sc-dmz "${JCMD[@]}" --config "$CONF" "$c")
      else cmd=("$SC_NET_DIR/sandbox-run.sh" exec banking "$PROFILE" -- "${JCMD[@]}" --config "$CONF" "$c"); fi ;;
    sandbox)
      if [ "$PLAIN" = 1 ]; then cmd=(ip netns exec sc-sandbox "${JCMD[@]}" --config "$CONF" "$c")
      else cmd=("$SC_NET_DIR/sandbox-run.sh" exec crypto "$PROFILE" -- "${JCMD[@]}" --config "$CONF" "$c"); fi ;;
    sandbox+)
      if [ "$PLAIN" = 1 ]; then cmd=(ip netns exec sc-sandbox "${JCMD[@]}" --config "$CONF" "$c")
      else
        if [ "$DRY_RUN" = 0 ]; then
          for f in run/crypto/metrics.key run/crypto/tls.p12 run/crypto/tls.pass run/crypto/trust.p12 run/monitor/metrics.csv; do
            [ ! -L "$f" ] || { echo "NO RESULT    $c"; echo "    refusing $f: it is a symbolic link"; FAILED+=("$c"); return 0; }
          done
        fi
        # Still uid 0, but the only capability left is CAP_DAC_READ_SEARCH and none can be regained.
        cmd=(ip netns exec sc-sandbox setpriv "--bounding-set=-all,+dac_read_search" --inh-caps=-all --no-new-privs --
             "${JCMD[@]}" --config "$CONF" "$c")
      fi ;;
    auditor)
      if [ "$PLAIN" = 1 ]; then cmd=("${JCMD[@]}" --config "$CONF" "$c")
      else
        if [ "$DRY_RUN" = 0 ]; then auditor_copy || { echo "NO RESULT    $c"; FAILED+=("$c"); return 0; }; fi
        cmd=("${JCMD[@]}" --config "$AUDIT_DIR/auditor.properties" "$c")
        if [ -n "${SUDO_UID:-}" ]; then
          cmd=(setpriv --reuid="$SUDO_UID" --regid="${SUDO_GID:-$SUDO_UID}" --init-groups --inh-caps=-all --bounding-set=-all -- "${cmd[@]}")
        fi
      fi ;;
  esac
  printf '# %-26s position %-9s cmd:' "$c" "$pos"; printf ' %q' "${cmd[@]}" | sed "s|$P/||g"; printf '\n'
  [ "$DRY_RUN" = 1 ] && return 0
  local out
  out=$("${cmd[@]}" 2>&1)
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
