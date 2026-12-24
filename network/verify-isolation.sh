#!/usr/bin/env bash
# Checks the isolation claims of the netns profile and prints one PASS/FAIL
# line per check together with the command that was run. Exit status 1 if
# any check fails. The output is meant to be screenshotted (acceptance
# criterion 8 and spec 5.1.1).
#
#   sudo network/verify-isolation.sh [--network-only] [--with-listeners]
#                                    [--timeout SECONDS]
#
#   --network-only    skip the OS-user, file and audit-log checks (parts D, E)
#   --with-listeners  start a throw-away TCP listener on every service port
#                     that has no listener, so that permitted flows show
#                     "open" even when the Java services are down (needs python3)
#   --timeout N       seconds to wait per TCP probe (default 2)
#
# How a result is read. The router never rejects, it only drops. So for a
# TCP connection attempt:
#   timeout  = the SYN was dropped on the way (blocked by the router)
#   open     = the SYN reached a listener (forwarded)
#   refused  = the SYN reached the target host, which has no listener on that
#              port and answered RST (forwarded: the router let it through)
# A flow that must be blocked passes only on "timeout". A flow that must be
# permitted passes on "open", and on "refused" with a note that the service
# was not running.
#
# Run it with the services up (sandbox-run.sh all) to get "open" on the
# permitted flows and to have the process and audit-log checks apply.
set -uo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

NETWORK_ONLY=0
WITH_LISTENERS=0
PROBE_TIMEOUT=2
while [ $# -gt 0 ]; do
  case "$1" in
    --network-only) NETWORK_ONLY=1; shift ;;
    --with-listeners) WITH_LISTENERS=1; shift ;;
    --timeout) [ $# -ge 2 ] || usage; PROBE_TIMEOUT=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done
[ "$(id -u)" = 0 ] || die "this script must run as root (sudo $0)"
need_tools ip nft timeout bash awk grep sed
HAVE_PY=0; command -v python3 >/dev/null && HAVE_PY=1

RUN_DIR=$SC_PROJECT/run
PASS=0; FAIL=0; SKIP=0
LISTENER_PIDS=()
cleanup() { for p in "${LISTENER_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

section() { printf '\n--- %s ---\n' "$*"; }
# report <PASS|FAIL|SKIP> <id> <description> <observed> <command>
report() {
  case "$1" in PASS) PASS=$((PASS + 1));; FAIL) FAIL=$((FAIL + 1));; SKIP) SKIP=$((SKIP + 1));; esac
  printf '[%s] %-4s %-58s %s\n' "$1" "$2" "$3" "$4"
  [ -z "${5:-}" ] || printf '            cmd: %s\n' "$5"
}

# tcp_probe <namespace or "host"> <address> <port>: prints open | refused | timeout | unreachable | error.
PROBE_CMD=
tcp_probe() {
  local where=$1 addr=$2 port=$3 out rc
  local inner="exec 3<>/dev/tcp/$addr/$port"
  if [ "$where" = host ]; then
    PROBE_CMD="timeout $PROBE_TIMEOUT bash -c '$inner'"
    out=$(timeout "$PROBE_TIMEOUT" bash -c "$inner" 2>&1); rc=$?
  else
    PROBE_CMD="ip netns exec $where timeout $PROBE_TIMEOUT bash -c '$inner'"
    out=$(ip netns exec "$where" timeout "$PROBE_TIMEOUT" bash -c "$inner" 2>&1); rc=$?
  fi
  if [ $rc -eq 0 ]; then echo open
  elif [ $rc -eq 124 ]; then echo timeout
  elif grep -qi 'refused' <<< "$out"; then echo refused
  elif grep -qiE 'unreachable|no route' <<< "$out"; then echo unreachable
  else echo error
  fi
}

# must_block <id> <description> <where> <address> <port>
must_block() {
  local r; r=$(tcp_probe "$3" "$4" "$5")
  if [ "$r" = timeout ]; then report PASS "$1" "$2" "result=timeout (dropped)" "$PROBE_CMD"
  else report FAIL "$1" "$2" "result=$r (expected timeout)" "$PROBE_CMD"; fi
}

# must_pass <id> <description> <where> <address> <port>
must_pass() {
  local r; r=$(tcp_probe "$3" "$4" "$5")
  case "$r" in
    open) report PASS "$1" "$2" "result=open" "$PROBE_CMD" ;;
    refused) report PASS "$1" "$2" "result=refused (forwarded; no listener on the target)" "$PROBE_CMD" ;;
    *) report FAIL "$1" "$2" "result=$r (expected open)" "$PROBE_CMD" ;;
  esac
}

# Value of a named counter of the router table, or empty if it does not exist.
counter_packets() {
  ip netns exec "$SC_ROUTER_NS" nft list counter inet sc_filter "$1" 2>/dev/null | awk '$1 == "packets" {print $2; exit}'
}

# must_count <id> <description> <counter> <value before>
must_count() {
  local now; now=$(counter_packets "$3")
  local cmd="ip netns exec $SC_ROUTER_NS nft list counter inet sc_filter $3"
  if [ -z "$now" ] || [ -z "$4" ]; then report FAIL "$1" "$2" "counter $3 not found" "$cmd"
  elif [ "$now" -gt "$4" ]; then report PASS "$1" "$2" "packets $4 -> $now" "$cmd"
  else report FAIL "$1" "$2" "packets $4 -> $now (no increase)" "$cmd"; fi
}

# as_user <user> <command...>: runs with the user's uid and gid, no supplementary
# groups, no capabilities, from the current directory.
as_user() { local u=$1; shift; setpriv --reuid="$u" --regid="$u" --clear-groups --inh-caps=-all --bounding-set=-all -- "$@"; }

# must_deny <id> <description> <user> <shell command, run in $RUN_DIR>
must_deny() {
  local out rc
  out=$(cd "$RUN_DIR" && as_user "$3" sh -c "$4" 2>&1 >/dev/null); rc=$?
  local cmd="(cd run && setpriv --reuid=$3 --regid=$3 --clear-groups sh -c '$4')"
  if [ $rc -ne 0 ] && grep -qiE 'permission denied|not permitted' <<< "$out"; then
    report PASS "$1" "$2" "$(head -n 1 <<< "$out" | sed 's/^sh: [0-9]*: //')" "$cmd"
  elif [ $rc -ne 0 ]; then
    report FAIL "$1" "$2" "failed for another reason: $(head -n 1 <<< "$out")" "$cmd"
  else
    report FAIL "$1" "$2" "the command SUCCEEDED" "$cmd"
  fi
}

# must_allow: positive control, proves that the denials above are not an artefact of the test.
must_allow() {
  local out rc
  out=$(cd "$RUN_DIR" && as_user "$3" sh -c "$4" 2>&1 >/dev/null); rc=$?
  local cmd="(cd run && setpriv --reuid=$3 --regid=$3 --clear-groups sh -c '$4')"
  if [ $rc -eq 0 ]; then report PASS "$1" "$2" "allowed (control)" "$cmd"
  else report FAIL "$1" "$2" "control failed: $(head -n 1 <<< "$out")" "$cmd"; fi
}

echo "verify-isolation: $(date -Is)   host $(uname -n)   kernel $(uname -r)"

section "0. Preconditions"
absent=
for ns in "${SC_ALL_NS[@]}"; do ns_exists "$ns" || absent="$absent $ns"; done
[ -z "$absent" ] || die "namespace(s) missing:$absent. Run network/netns-up.sh first."
ip netns exec "$SC_ROUTER_NS" nft list table inet sc_filter >/dev/null 2>&1 || die "table inet sc_filter is not loaded in $SC_ROUTER_NS"
PROFILE=$(cat "$SC_STATE_DIR/profile" 2>/dev/null || echo unknown)
policy=$(ip netns exec "$SC_ROUTER_NS" nft list chain inet sc_filter forward | grep -o 'policy [a-z]*' | head -n 1)
if [ "$policy" = "policy drop" ]; then report PASS P1 "router forward chain default policy" "$policy (profile $PROFILE)" "ip netns exec $SC_ROUTER_NS nft list chain inet sc_filter forward"
else report FAIL P1 "router forward chain default policy" "${policy:-none}" "ip netns exec $SC_ROUTER_NS nft list chain inet sc_filter forward"; fi
fwd=$(ip netns exec "$SC_ROUTER_NS" cat /proc/sys/net/ipv4/ip_forward)
if [ "$fwd" = 1 ]; then report PASS P2 "router forwards (so a timeout is the ACL, not a missing route)" "ip_forward=1" "ip netns exec $SC_ROUTER_NS cat /proc/sys/net/ipv4/ip_forward"
else report FAIL P2 "router forwards" "ip_forward=$fwd" ""; fi
for zone in "${SC_ZONES[@]}"; do
  gw=$SC_PREFIX.${SC_ZONE_NET[$zone]}.1
  if ip netns exec "${SC_ZONE_NS[$zone]}" ping -c 1 -W 1 "$gw" >/dev/null 2>&1; then
    report PASS "P3" "link ${SC_ZONE_NS[$zone]} <-> router is up" "ping $gw ok" "ip netns exec ${SC_ZONE_NS[$zone]} ping -c 1 -W 1 $gw"
  else
    report FAIL "P3" "link ${SC_ZONE_NS[$zone]} <-> router is up" "ping $gw failed" "ip netns exec ${SC_ZONE_NS[$zone]} ping -c 1 -W 1 $gw"
  fi
done

if [ "$WITH_LISTENERS" = 1 ]; then
  if [ "$HAVE_PY" = 1 ]; then
    for spec in "sc-dmz:$SC_PREFIX.10.2:8443" "sc-sandbox:$SC_PREFIX.30.2:9100" "sc-ot:$SC_PREFIX.40.2:9443" \
                "sc-ot:$SC_PREFIX.40.2:9444" "sc-safety:$SC_PREFIX.20.2:9543" "sc-mgmt:$SC_PREFIX.50.2:9701"; do
      IFS=: read -r ns addr port <<< "$spec"
      if [ "$(tcp_probe "$ns" "$addr" "$port")" != open ]; then
        ip netns exec "$ns" python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(64)
while True:
    c, _ = s.accept(); c.close()' "$addr" "$port" &
        LISTENER_PIDS+=($!)
        echo "   temporary listener in $ns on $addr:$port"
      fi
    done
    sleep 0.5
  else
    echo "   --with-listeners needs python3: not started"
  fi
fi

c_sbx_ot=$(counter_packets cnt_drop_sandbox_ot)
c_sbx=$(counter_packets cnt_drop_sandbox)
c_wan=$(counter_packets cnt_drop_wan)
T0=$(date '+%Y-%m-%d %H:%M:%S')

section "A. Sandbox (crypto, 10.50.30.2) may not initiate any connection"
must_block A1 "sandbox -> city:9443 (normal actuation)"        sc-sandbox "$SC_PREFIX.40.2" 9443
must_block A2 "sandbox -> city:9444 (priority / override)"      sc-sandbox "$SC_PREFIX.40.2" 9444
must_block A3 "sandbox -> emergency:9543"                       sc-sandbox "$SC_PREFIX.20.2" 9543
must_block A4 "sandbox -> monitor:9701 (audit witness)"         sc-sandbox "$SC_PREFIX.50.2" 9701
must_block A5 "sandbox -> banking:8443 (no outbound flow)"      sc-sandbox "$SC_PREFIX.10.2" 8443
must_block A6 "sandbox -> router itself :22"                    sc-sandbox "$SC_PREFIX.30.1" 22
must_block A7 "sandbox -> WAN host :22"                         sc-sandbox "$SC_WAN_HOST_IP" 22

section "B. From the WAN (host address $SC_WAN_HOST_IP, same position as Kali) only banking:8443 answers"
must_pass  B1 "WAN -> banking:8443 (public API)"                host "$SC_BANKING_IP" 8443
n=2
for target in "$SC_BANKING_IP:22" "$SC_BANKING_IP:80" "$SC_BANKING_IP:443" "$SC_PREFIX.30.2:9100" "$SC_PREFIX.40.2:9443" \
              "$SC_PREFIX.40.2:9444" "$SC_PREFIX.20.2:9543" "$SC_PREFIX.50.2:9701" "$SC_WAN_ROUTER_IP:22"; do
  must_block "B$n" "WAN -> $target" host "${target%:*}" "${target#*:}"
  n=$((n + 1))
done
# UDP has no handshake to observe; the datagram must show up in the WAN drop counter (part F).
if timeout 2 bash -c "echo forged > /dev/udp/$SC_PREFIX.50.2/9700" 2>/dev/null; then
  echo "   sent one UDP datagram WAN -> monitor:9700 (checked through the counter in part F)"
fi

section "C. Permitted flows of the flow table (spec 5.1) and their neighbours"
must_pass  C1 "F3 banking -> city:9443"                         sc-dmz     "$SC_PREFIX.40.2" 9443
must_pass  C2 "F4 emergency -> city:9444"                       sc-safety  "$SC_PREFIX.40.2" 9444
must_pass  C3 "F5 monitor -> city:9444"                         sc-mgmt    "$SC_PREFIX.40.2" 9444
must_pass  C4 "F2 banking -> crypto:9100"                       sc-dmz     "$SC_PREFIX.30.2" 9100
must_pass  C5 "F8 city -> monitor:9701"                         sc-ot      "$SC_PREFIX.50.2" 9701
must_block C6 "banking -> city:9444 (priority port is not its flow)" sc-dmz "$SC_PREFIX.40.2" 9444
must_block C7 "emergency -> city:9443 (normal port is not its flow)" sc-safety "$SC_PREFIX.40.2" 9443
must_block C8 "city -> banking:8443 (OT may not initiate to the DMZ)" sc-ot "$SC_PREFIX.10.2" 8443
must_block C9 "banking -> emergency:9543"                       sc-dmz     "$SC_PREFIX.20.2" 9543
if [ "$HAVE_PY" = 1 ]; then
  cmd="ip netns exec sc-safety python3 -c 'socket.create_connection((\"$SC_PREFIX.40.2\", 9444), $PROBE_TIMEOUT, source_address=(\"$SC_PROBE_IP\", 0))'"
  r=$(ip netns exec sc-safety python3 -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], 9444), float(sys.argv[3]), source_address=(sys.argv[2], 0)); print("open")
except socket.timeout: print("timeout")
except ConnectionRefusedError: print("refused")
except OSError as e: print("error:%s" % e)' "$SC_PREFIX.40.2" "$SC_PROBE_IP" "$PROBE_TIMEOUT" 2>&1)
  if [ "$r" = timeout ]; then report PASS C10 "officer station $SC_PROBE_IP -> city:9444 (only the service may)" "result=timeout (dropped)" "$cmd"
  else report FAIL C10 "officer station $SC_PROBE_IP -> city:9444 (only the service may)" "result=$r (expected timeout)" "$cmd"; fi
else
  report SKIP C10 "officer station $SC_PROBE_IP -> city:9444" "python3 not installed (needed to bind the source address)" ""
fi

# F7 for the probe station: its metric datagrams (source 10.50.20.9) must be
# forwarded to monitor:9700/udp, or the dashboard's Emergency availability
# stays empty. UDP has no answer to observe, so the rule's own counter is read.
f7_packets() { ip netns exec "$SC_ROUTER_NS" nft list chain inet sc_filter forward | sed -n 's/.*counter packets \([0-9]*\) .*comment "F7 .*/\1/p' | head -n 1; }
if [ "$HAVE_PY" = 1 ]; then
  f7_before=$(f7_packets); other_before=$(counter_packets cnt_drop_other)
  ip netns exec sc-safety python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 0))
for _ in range(3): s.sendto(b"verify-isolation", (sys.argv[2], 9700))' "$SC_PROBE_IP" "$SC_PREFIX.50.2" 2>/dev/null
  f7_after=$(f7_packets); other_after=$(counter_packets cnt_drop_other)
  cmd="ip netns exec sc-safety python3 (3 UDP datagrams $SC_PROBE_IP -> $SC_PREFIX.50.2:9700); nft list chain inet sc_filter forward | grep F7"
  if [ -n "$f7_before" ] && [ "$((f7_after - f7_before))" -ge 3 ] && [ "$other_after" = "$other_before" ]; then
    report PASS C11 "F7 probe station $SC_PROBE_IP -> monitor:9700/udp (metric datagrams)" "F7 counter $f7_before -> $f7_after, none dropped" "$cmd"
  else
    report FAIL C11 "F7 probe station $SC_PROBE_IP -> monitor:9700/udp (metric datagrams)" "F7 counter ${f7_before:-?} -> ${f7_after:-?}, cnt_drop_other $other_before -> $other_after" "$cmd"
  fi
  # And only that port: the station may not reach the audit witness.
  r=$(ip netns exec sc-safety python3 -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], 9701), float(sys.argv[3]), source_address=(sys.argv[2], 0)); print("open")
except socket.timeout: print("timeout")
except ConnectionRefusedError: print("refused")
except OSError as e: print("error:%s" % e)' "$SC_PREFIX.50.2" "$SC_PROBE_IP" "$PROBE_TIMEOUT" 2>&1)
  if [ "$r" = timeout ]; then report PASS C12 "probe station $SC_PROBE_IP -> monitor:9701 (witness) blocked" "result=timeout (dropped)" ""
  else report FAIL C12 "probe station $SC_PROBE_IP -> monitor:9701 (witness) blocked" "result=$r (expected timeout)" ""; fi
else
  report SKIP C11 "F7 probe station -> monitor:9700/udp" "python3 not installed (needed to bind the source address)" ""
fi

if [ "$NETWORK_ONLY" = 0 ]; then
  section "D. OS-level sandbox: users, files, running units (spec 5.1.1)"
  command -v setpriv >/dev/null || die "setpriv (util-linux) not found"
  if ! id sc-crypto >/dev/null 2>&1 || [ ! -d "$RUN_DIR/banking" ]; then
    report SKIP D0 "service users and run directories" "not prepared: run network/sandbox-run.sh prepare" ""
  else
    for d in banking city crypto emergency monitor; do
      st=$(stat -c '%U %a' "$RUN_DIR/$d" 2>/dev/null)
      if [ "$st" = "sc-$d 700" ]; then report PASS D1 "run/$d is owned by sc-$d, mode 0700" "$st" "stat -c '%U %a' run/$d"
      else report FAIL D1 "run/$d is owned by sc-$d, mode 0700" "${st:-missing}" "stat -c '%U %a' run/$d"; fi
    done
    must_allow D2 "control: sc-crypto reads the public keys in run/pub" sc-crypto 'cat pub/authority.pub'
    must_allow D3 "control: sc-crypto reads its own run/crypto/tls.p12" sc-crypto 'cat crypto/tls.p12'
    must_deny  D4 "sc-crypto reads banking's command signing keys"   sc-crypto 'cat banking/*.key'
    must_deny  D5 "sc-crypto reads the city's receipt and audit keys" sc-crypto 'cat city/*.key'
    must_deny  D6 "sc-crypto reads banking's capability tokens"      sc-crypto 'cat banking/*.token'
    must_deny  D7 "sc-crypto reads the emergency signing key"        sc-crypto 'cat emergency/*.key'
    n=8
    for d in banking city emergency monitor ca officer; do
      must_deny "D$n" "sc-crypto lists run/$d" sc-crypto "ls $d"
      n=$((n + 1))
    done
    must_deny  D14 "sc-banking reads the city's keys (zones are mutual)" sc-banking 'cat city/*.key'
    must_deny  D14 "sc-city lists the witness store run/monitor/witness" sc-city 'ls monitor/witness'
    must_deny  D14 "sc-city reads the witness's signing key" sc-city 'cat monitor/witness.key'
    must_deny  D14 "sc-probe (officer station) reads the emergency signing key" sc-probe 'cat emergency/emergency.key'
    if [ -n "$(find "$RUN_DIR/crypto" -maxdepth 1 \( \( -name '*.key' ! -name 'metrics.key' \) -o -name '*.token' \) 2>/dev/null)" ]; then
      report FAIL D15 "run/crypto holds no signing key and no capability token" "found one" "find run/crypto -name '*.key' -o -name '*.token'"
    else
      report PASS D15 "run/crypto holds no signing key and no capability token" "only TLS material and metrics.key" "find run/crypto -name '*.key' -o -name '*.token'"
    fi

    # Inside the sandbox as systemd builds it: the other directories do not even exist.
    if command -v systemd-run >/dev/null && [ -d /run/systemd/system ]; then
      view=$("$SC_NET_DIR/sandbox-run.sh" exec crypto -- /usr/bin/ls run 2>&1 | tr '\n' ' ')
      cmd="network/sandbox-run.sh exec crypto -- /usr/bin/ls run"
      if [ "$(tr -s ' ' <<< "$view" | sed 's/ $//')" = "crypto pub" ]; then report PASS D16 "sandbox view of run/ from the crypto unit" "sees: $view" "$cmd"
      else report FAIL D16 "sandbox view of run/ from the crypto unit" "sees: $view(expected: crypto pub)" "$cmd"; fi
      out=$("$SC_NET_DIR/sandbox-run.sh" exec crypto -- /usr/bin/cat run/banking/banking-payments.key 2>&1 >/dev/null)
      cmd="network/sandbox-run.sh exec crypto -- /usr/bin/cat run/banking/banking-payments.key"
      if grep -qiE 'no such file|permission denied' <<< "$out"; then report PASS D17 "crypto unit opens banking's signing key" "$(head -n 1 <<< "$out")" "$cmd"
      else report FAIL D17 "crypto unit opens banking's signing key" "not refused: $(head -n 1 <<< "$out")" "$cmd"; fi
    else
      report SKIP D16 "sandbox view from the crypto unit" "systemd is not running here" ""
    fi

    # Properties of the running units, read from the kernel, not from the unit file.
    for svc in "${SC_SERVICES[@]}"; do
      pid=$(systemctl show "sc-$svc" -p MainPID --value 2>/dev/null || true)
      if [ -z "$pid" ] || [ "$pid" = 0 ]; then
        report SKIP D18 "unit sc-$svc: user, namespace, capabilities" "not running" ""
        continue
      fi
      uid_name=$(stat -c %U "/proc/$pid" 2>/dev/null)
      nsname=$(ip netns identify "$pid" 2>/dev/null)
      capeff=$(awk '/^CapEff:/ {print $2}' "/proc/$pid/status")
      capbnd=$(awk '/^CapBnd:/ {print $2}' "/proc/$pid/status")
      nnp=$(awk '/^NoNewPrivs:/ {print $2}' "/proc/$pid/status")
      obs="user=$uid_name netns=$nsname CapEff=$capeff CapBnd=$capbnd NoNewPrivs=$nnp"
      cmd="grep -E 'Cap(Eff|Bnd)|NoNewPrivs' /proc/$pid/status; ip netns identify $pid"
      if [ "$uid_name" = "sc-$svc" ] && [ "$nsname" = "${SC_SVC_NS[$svc]}" ] && [ "$capeff" = 0000000000000000 ] \
         && [ "$capbnd" = 0000000000000000 ] && [ "$nnp" = 1 ]; then
        report PASS D18 "unit sc-$svc: own user, own namespace, no capabilities" "$obs" "$cmd"
      else
        report FAIL D18 "unit sc-$svc: own user, own namespace, no capabilities" "$obs" "$cmd"
      fi
    done
  fi

  section "E. Audit log is append-only for its own writer (spec 7, netns profile)"
  LOG=$RUN_DIR/city/audit.log
  if [ ! -f "$LOG" ] || ! id sc-city >/dev/null 2>&1; then
    report SKIP E1 "audit log append-only (run/city/audit.log)" "no $LOG yet: start the city once, then network/sandbox-run.sh seal-audit" ""
  else
    need_tools lsattr truncate stat
    attrs=$(lsattr "$LOG" 2>/dev/null | awk '{print $1}')
    if grep -q a <<< "$attrs"; then report PASS E1 "append-only attribute is set on run/city/audit.log" "lsattr: $attrs" "lsattr run/city/audit.log"
    else report FAIL E1 "append-only attribute is set on run/city/audit.log" "lsattr: ${attrs:-unsupported}" "lsattr run/city/audit.log"; fi
    # Both attempts are harmless should they succeed: the size is not changed
    # and nothing is written. Opening without O_APPEND is what the flag forbids.
    size=$(stat -c %s "$LOG")
    must_deny E2 "sc-city truncates its own audit log" sc-city "truncate -s $size city/audit.log"
    must_deny E3 "sc-city opens its audit log for rewriting" sc-city "exec 3<>city/audit.log"
    must_deny E4 "sc-crypto reads the audit log" sc-crypto "cat city/audit.log"
    size2=$(stat -c %s "$LOG")
    if [ "$size2" -ge "$size" ]; then report PASS E5 "audit log did not shrink during the checks" "$size -> $size2 bytes" "stat -c %s run/city/audit.log"
    else report FAIL E5 "audit log did not shrink during the checks" "$size -> $size2 bytes" "stat -c %s run/city/audit.log"; fi
  fi
fi

section "F. The blocked attempts above were counted by the router's logged-drop rules"
must_count F1 "counter of sandbox -> OT drops increased"        cnt_drop_sandbox_ot "$c_sbx_ot"
must_count F2 "counter of other sandbox drops increased"        cnt_drop_sandbox    "$c_sbx"
must_count F3 "counter of WAN drops increased (TCP and the UDP datagram)" cnt_drop_wan "$c_wan"
if command -v journalctl >/dev/null; then
  hits=$(journalctl -k --since "$T0" --no-pager 2>/dev/null | grep -c 'sc-drop-sandbox-ot: ' || true)
  if [ "${hits:-0}" -gt 0 ]; then
    report PASS F4 "kernel log has sc-drop-sandbox-ot lines since $T0" "$hits line(s)" "journalctl -k --since '$T0' | grep sc-drop-sandbox-ot"
    journalctl -k --since "$T0" --no-pager 2>/dev/null | grep 'sc-drop-sandbox-ot: ' | head -n 2 | sed 's/^/            /'
  else
    report SKIP F4 "kernel log has sc-drop-sandbox-ot lines" "none found (needs net.netfilter.nf_log_all_netns=1; the counters above are the proof)" "journalctl -k --since '$T0' | grep sc-drop-sandbox-ot"
  fi
fi

echo
echo "Drop counters of the router (profile $PROFILE):"
ip netns exec "$SC_ROUTER_NS" nft list counters table inet sc_filter | awk '$1 == "counter" {name=$2} $1 == "packets" {printf "   %-24s packets %s\n", name, $2}'
echo
printf 'SUMMARY: %d passed, %d failed, %d skipped   (%s, profile %s)\n' "$PASS" "$FAIL" "$SKIP" "$(date -Is)" "$PROFILE"
[ "$FAIL" -eq 0 ] || exit 1
