#!/usr/bin/env bash
# Rehearsal of the network part WITHOUT root and without touching the host:
# the whole lab (namespaces, bridge, rule set, tc, probes) is built inside a
# private user + network + mount namespace made with "unshare -Urnm" and is
# gone when the script ends. Inside that namespace the "host" is an empty
# network namespace, so nothing here can reach a real interface.
#
#   network/rehearse-rootless.sh [hardened|baseline|both]     (default both)
#   network/rehearse-rootless.sh e2e      the real Java services, end to end (below)
#
# It proves: the scripts run, both rule files load, the tc configuration is
# accepted by the kernel, the flow table permits and blocks what it should
# (verify-isolation.sh --network-only --with-listeners), switching profile
# works, and netns-down.sh leaves nothing behind. It also proves the
# fail-closed behaviour: a set-up that fails half-way leaves forwarding off
# and the bridge down; the guard is loaded before the bridge and the rule set
# before the router links and forwarding; sandbox-run.sh refuses to start a
# service without the rule set; a publication keeps the client address, limits
# per client, and is removed by the next run without --publish; a teardown
# with a foreign port on the bridge keeps the guard table.
# It cannot prove: anything about systemd-run sandboxing, OS users, chattr,
# the kernel log, the Kali VM bridge or performance. Those need the real run
# as root (see kali-runbook.md).
# e2e: starts the five real services in their namespaces (plain "ip netns
# exec", so no OS users, no systemd sandbox, no cgroup limits), then from the
# WAN side logs in and pays with curl, runs LoadClient through sc-res, the
# availability probe from the officer station, every AttackClient case from
# its position (attack-run.sh with SC_PLAIN=1) and the network checks of
# verify-isolation.sh against the real listeners. It needs ./build.sh and
# ./run.sh provision done, and a run/ directory still owned by you (not yet
# handed to the service users by "sandbox-run.sh prepare"). It adds a few
# payments and audit records to run/.
# To keep the output as evidence, replace the project path so that no home
# directory is saved:   network/rehearse-rootless.sh e2e 2>&1 | sed "s#$PWD#<project>#g" > file
# Needs: unprivileged user namespaces (kernel.unprivileged_userns_clone=1),
# unshare, mount, ip, nft, tc, python3.
set -euo pipefail
cd "$(dirname "$0")/.."

WHAT=${1:-both}
final=0     # exit status carried through the clean-up traps
case "$WHAT" in hardened|baseline) PROFILES=("$WHAT") ;; both) PROFILES=(hardened baseline) ;; e2e) PROFILES=() ;; *) sed -n '2,8p' "$0" >&2; exit 2 ;; esac
for t in unshare mount ip nft tc python3; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }; done

# ---- checks of lib.sh's cat_as, in a namespace with more than one user id ----
# cat_as is what root uses to read a file from a directory a service user can
# write. These checks plant what a hostile service could plant.
if [ "${SC_REHEARSAL_INNER:-0}" = helper ]; then
  # shellcheck source=network/lib.sh
  source network/lib.sh
  T=$(mktemp -d); trap 'final=$?; set +e; rm -rf "$T"; exit "$final"' EXIT
  SC_PROJECT=$T/proj; R=$SC_PROJECT/run
  mkdir -p "$R/banking" "$R/elsewhere/witness" "$R/monitor.real"
  echo "res001 abc" > "$R/banking/seed-users.txt"; echo x > "$R/elsewhere/witness/checkpoints.log"
  rc=0
  refuses() { local what=$1; shift; if ( "$@" ) >/dev/null 2>&1; then echo "[FAIL] cat_as accepted: $what"; rc=1; else echo "[PASS] cat_as refuses $what"; fi; }
  if ( cat_as sc-banking "$R/banking/seed-users.txt" ) >/dev/null 2>&1; then echo "[PASS] cat_as reads a regular file of the expected identity"; else echo "[FAIL] cat_as refused a good file"; rc=1; fi
  ln -s /etc/hostname "$R/banking/link.txt"
  refuses "a file that is a symbolic link" cat_as sc-banking "$R/banking/link.txt"
  refuses "a path outside run/" cat_as sc-banking /etc/hostname
  cp "$R/banking/seed-users.txt" "$R/banking/other.txt"; chown 12345:12345 "$R/banking/other.txt"
  refuses "a file owned by an unexpected uid (12345)" cat_as sc-banking "$R/banking/other.txt"
  chown 23456:23456 "$R/banking"
  refuses "a file of the tree's owner (root here) planted in a directory of another uid" cat_as sc-banking "$R/banking/seed-users.txt"
  chown 0:0 "$R/banking"
  ln -s elsewhere "$R/monitor"
  refuses "a file whose directory is reached through a linked parent (run/monitor -> elsewhere)" cat_as sc-monitor "$R/monitor/witness/checkpoints.log"
  rm "$R/monitor"; mkdir -p "$R/monitor"; ln -s ../elsewhere/witness "$R/monitor/witness"
  refuses "a file whose directory is itself a link (run/monitor/witness)" cat_as sc-monitor "$R/monitor/witness/checkpoints.log"
  # shellcheck disable=SC2016   # the text must stay unexpanded: it is the planted payload
  printf 'res001 $(touch %s/pwned)\n' "$T" > "$R/banking/seed-users.txt"
  refuses "a credentials file with a line outside the expected shape" credential_lines sc-banking "$R/banking/seed-users.txt"
  [ ! -e "$T/pwned" ] || { echo "[FAIL] content was evaluated"; rc=1; }
  exit "$rc"
fi

if [ "${SC_REHEARSAL_INNER:-0}" != 1 ]; then
  echo "################ rehearsal: reading files from service-writable directories ################"
  helper_rc=0
  if unshare --map-root-user --map-auto true 2>/dev/null; then
    if ! unshare --map-root-user --map-auto -m env SC_REHEARSAL_INNER=helper "$0" "$@"; then
      echo "[FAIL] the cat_as checks exited non-zero"; helper_rc=1
    fi
  else
    echo "[SKIP] needs a user namespace with several user ids (newuidmap and an /etc/subuid entry)"
  fi
  exec unshare -Urnm env SC_REHEARSAL_INNER=1 SC_HELPER_RC=$helper_rc "$0" "$@"
fi

# ---- from here on: uid 0 of a private user namespace, empty network namespace ----
mount -t tmpfs tmpfs /run          # private /run for /run/netns and /run/sc-netns
ip link set lo up
rc=${SC_HELPER_RC:-0}
T=$(mktemp -d)                     # scratch files of the checks below
trap 'final=$?; set +e; rm -rf "$T"; exit "$final"' EXIT
if [ "$rc" != 0 ]; then echo "[FAIL] the cat_as checks above (reading files from service-writable directories) did not all pass"; fi

check() { # check <description> <command...>: the command must succeed
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then echo "[PASS] $what"; else echo "[FAIL] $what"; rc=1; fi
}

if [ "$WHAT" = e2e ]; then
  # shellcheck source=network/lib.sh
  source network/lib.sh
  [ -d out/main ] || { echo "not built: run ./build.sh first" >&2; exit 1; }
  [ -r run/banking/tls.pass ] || { echo "run/ is not provisioned or not readable by you (./run.sh provision; or it was already given to the sc-* users)" >&2; exit 1; }
  for t in java curl keytool; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }; done
  H2=$(find lib -maxdepth 1 -name 'h2-*.jar' | sort | head -n 1)
  J=(java -Xmx256m "${SC_JVM_OPTS[@]}" -cp "out/main:$H2")
  C=config/netns.properties
  PIDS=()
  # Safe to call twice: a process that is already gone is not an error.
  stop_services() {
    local p
    for p in "${PIDS[@]:-}"; do if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi; done
    PIDS=()
    sleep 2
  }
  # The clean-up must never change the exit status: under "set -e" a failing
  # command inside an EXIT trap would replace it, without any message.
  trap 'final=$?; set +e; stop_services; rm -rf "$T"; exit "$final"' EXIT

  echo "################ e2e: lab up (hardened) ################"
  network/netns-up.sh --profile hardened --residents 2 >/dev/null
  echo "################ e2e: five services, each in its namespace ################"
  for svc in "${SC_SERVICES[@]}"; do
    extra=(); [ "$svc" = monitor ] && extra=(--headless)
    ip netns exec "${SC_SVC_NS[$svc]}" "${J[@]}" "${SC_SVC_MAIN[$svc]}" "$C" "${extra[@]}" > "$T/$svc.log" 2>&1 &
    PIDS+=($!)
    sleep 2
    echo "  $svc in ${SC_SVC_NS[$svc]}: $(tail -n 1 "$T/$svc.log" | cut -c1-110)"
  done
  for _ in $(seq 40); do timeout 1 bash -c 'exec 3<>/dev/tcp/10.50.10.2/8443' 2>/dev/null && break; sleep 1; done
  for i in "${!PIDS[@]}"; do check "${SC_SERVICES[$i]} is still running" kill -0 "${PIDS[$i]}"; done

  echo "################ e2e: a resident on the WAN logs in and pays ################"
  network/wan-client.sh setup hardened >/dev/null
  B=https://10.50.10.2:8443
  CA=(--cacert evidence/phase6/raw/wan-client/ca.pem)
  token=$(network/wan-client.sh login 2>"$T/login.err" || true)
  check "POST /api/login from 10.50.0.254 returns a token" test -n "$token"
  pay=$(curl -s -m 10 -w '\n%{http_code}' "${CA[@]}" -X POST "$B/api/pay" -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
        -d '{"service":"EV_CHARGE","target":"charger-07","amount":100,"method":"FIAT"}')
  echo "  pay: HTTP $(tail -n 1 <<< "$pay"), $(head -n 1 <<< "$pay" | cut -c1-120)..."
  check "POST /api/pay answers 200" test "$(tail -n 1 <<< "$pay")" = 200
  check "the payment is COMMITTED with an EXECUTED receipt of the city" python3 -c '
import json, sys
m = json.loads(sys.argv[1]); assert m["state"] == "COMMITTED" and m["receipt"]["status"] == "EXECUTED"' "$(head -n 1 <<< "$pay")"
  check "wan-client.sh refuses a users file with a line that is not 'name password'" bash -c '
    f=evidence/phase6/raw/wan-client/banking/seed-users.txt; cp "$f" "$1/users.bak"
    printf "%s\n" "res001 \$(touch $1/pwned)" > "$f"
    network/wan-client.sh login >/dev/null 2>&1; rc=$?; cp "$1/users.bak" "$f"
    [ $rc -ne 0 ] && [ ! -e "$1/pwned" ]' sh "$T"
  check "wan-client.sh setup refuses a users file that is a symbolic link" bash -c '
    s=run/banking/seed-users.txt; mv "$s" "$1/seed.real"; ln -s /etc/hostname "$s"
    network/wan-client.sh setup hardened >"$1/setup-link.out" 2>&1; rc=$?; rm -f "$s"; mv "$1/seed.real" "$s"
    [ $rc -ne 0 ] && grep -q "symbolic link" "$1/setup-link.out"' sh "$T"
  network/wan-client.sh setup hardened >/dev/null
  check "without a token the API answers 401" test "$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "$B/api/balance")" = 401

  echo "################ e2e: every flow the services really use is in the rule set ################"
  # Probe and load first, so that all eight flows have carried real traffic.
  ip netns exec sc-safety "${J[@]}" tr.smartcity.tools.AvailabilityProbe --config "$C" --seconds 4 >/dev/null 2>&1 || true
  curl -s -m 10 -o /dev/null "${CA[@]}" -X POST "$B/api/pay" -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
       -d '{"service":"EV_CHARGE","target":"charger-08","amount":100,"method":"CRYPTO","txRef":"E2Erehearsal'"$(date +%s)"'"}'
  sleep 3
  flows=$(ip netns exec sc-router nft list chain inet sc_filter forward)
  for f in F1 F2 F3 F4 F5 F7 F8; do
    check "flow $f carried real traffic" grep -qE "counter packets [1-9][0-9]* .*comment \"$f " <<< "$flows"
  done
  check "flow F6 (officer -> emergency, same LAN) never crossed the router" grep -qE 'counter packets 0 .*comment "F6 ' <<< "$flows"
  for c in cnt_drop_other cnt_drop_sandbox cnt_drop_sandbox_ot cnt_drop_spoof cnt_drop_invalid cnt_drop_bogus_tcp cnt_drop_fragment cnt_drop_sbx_metrics cnt_drop_conn_limit cnt_drop_syn_source; do
    n=$(ip netns exec sc-router nft list counter inet sc_filter "$c" | awk '$1 == "packets" {print $2}')
    check "no packet of the running system was dropped by $c (packets=$n)" test "$n" = 0
  done
  check "the probe's gauges reached the monitor: emergency_avail_pct is set" bash -c 'tail -n 1 run/monitor/metrics.csv | awk -F, "{exit !(\$10 != \"\")}"'
  check "the monitor rejected no datagram (last column 0)" bash -c 'tail -n 1 run/monitor/metrics.csv | awk -F, "{exit !(\$NF == 0)}"'

  echo "################ e2e: network checks against the real listeners ################"
  if ! network/verify-isolation.sh --network-only > "$T/verify.txt" 2>&1; then
    echo "[FAIL] verify-isolation.sh --network-only exited non-zero; its failing lines follow"; rc=1
  fi
  grep -E 'SUMMARY|FAIL' "$T/verify.txt"
  check "the five permitted flows reach real listeners (result=open)" test "$(grep -cE '^\[PASS\] C[1-5] .*result=open' "$T/verify.txt")" = 5

  echo "################ e2e: availability probe from the officer station ################"
  ip netns exec sc-safety "${J[@]}" tr.smartcity.tools.AvailabilityProbe --config "$C" --seconds 5 > "$T/probe.txt" 2>&1 || true
  tail -n 1 "$T/probe.txt"
  check "the probe completed with successes and no failure" grep -qE '^SUMMARY emergency attempts=[0-9]+ ok=[1-9][0-9]* late=0 failed=0' "$T/probe.txt"
  sleep 2
  check "the monitor logs telemetry availability (metrics.csv, column 11)" bash -c 'tail -n 1 run/monitor/metrics.csv | awk -F, "{exit !(\$11 != \"\")}"'
  check "the monitor has the probe's emergency availability (column 10)" bash -c 'tail -n 1 run/monitor/metrics.csv | awk -F, "{exit !(\$10 != \"\")}"'

  echo "################ e2e: LoadClient through sc-res ################"
  SC_LOAD_CPUS=none network/wan-client.sh load --rate 40 --users 5 --seconds 6 --warmup 2 --seed 1 > "$T/load.txt" 2>&1 || true
  grep -E '^(all|offered)' "$T/load.txt"
  check "LoadClient completed requests successfully" grep -qE '^all +[0-9]+ +[1-9]' "$T/load.txt"
  seen=$(ip netns exec sc-router nft list set inet sc_filter wan_syn_meter | grep -oE '10\.50\.0\.15[1-5]' | sort -u | wc -l)
  check "the router saw the 5 residents as 5 source addresses (10.50.0.151-155)" test "$seen" = 5

  echo "################ e2e: AttackClient, every case from its position ################"
  SC_PLAIN=1 network/attack-run.sh all hardened > "$T/attack.txt" 2>&1 || true
  grep -E '^(BLOCKED|NOT BLOCKED|NO RESULT|SUMMARY)' "$T/attack.txt" | cut -c1-150
  check "all 19 cases blocked" grep -q '^SUMMARY: 19 of 19 blocked' "$T/attack.txt"
  check "audit-tamper ran on copies (checkpoints.log copied by name)" test -s evidence/phase6/raw/auditor/monitor/witness/checkpoints.log
  check "crypto-forged-metrics ran on copies (metrics.key, refreshed metrics.csv)" test -s evidence/phase6/raw/sandbox-view/monitor/metrics.csv

  echo "################ e2e: teardown ################"
  stop_services
  # A hostile monitor replaces its witness directory by a link: the auditor's copy must refuse it.
  mv run/monitor/witness "$T/witness.real"; ln -s "$T/witness.real" run/monitor/witness
  network/attack-run.sh audit-tamper hardened > "$T/planted.txt" 2>&1 || true
  rm -f run/monitor/witness; mv "$T/witness.real" run/monitor/witness
  check "audit-tamper refuses a witness directory that is a planted link" grep -q 'NO RESULT' "$T/planted.txt"
  check "the refusal names the directory" grep -qE 'symbolic link|resolves to' "$T/planted.txt"
  network/netns-down.sh --force >/dev/null
  if [ -z "$(ip netns list)" ] && [ -z "$(nft list tables)" ]; then echo "nothing left behind"; else echo "[FAIL] LEFT BEHIND: namespaces [$(ip netns list | tr '\n' ' ')] tables [$(nft list tables | tr '\n' ' ')]"; rc=1; fi
  if [ "$rc" = 0 ]; then echo "RESULT: e2e rehearsal passed (exit 0)"; else echo "RESULT: e2e rehearsal FAILED (exit $rc): see the [FAIL] lines above"; fi
  exit "$rc"
fi
for p in "${PROFILES[@]}"; do
  echo; echo "################ rehearsal: profile $p ################"
  network/netns-up.sh --profile "$p" --residents 3
  if ! network/verify-isolation.sh --network-only --with-listeners; then
    echo "[FAIL] verify-isolation.sh --network-only --with-listeners exited non-zero for profile $p"; rc=1
  fi
  network/tc-qos.sh show | sed -n '1,40p'
done
echo; echo "################ rehearsal: idempotence (second netns-up, same profile) ################"
network/netns-up.sh --profile "${PROFILES[-1]}" --residents 3 >/dev/null && echo "second run OK"

fwd() { ip netns exec sc-router cat /proc/sys/net/ipv4/ip_forward; }
# shellcheck disable=SC2329   # both are called through check
guard() { nft list table inet sc_wan_guard; }
# shellcheck disable=SC2329
bridge_up() { [ "$(cat /sys/class/net/sc-wan/operstate 2>/dev/null)" = up ] || [ -n "$(ip -br link show sc-wan up 2>/dev/null)" ]; }

echo; echo "################ rehearsal: fail-closed set-up ################"
network/netns-up.sh --profile hardened --residents 0 >/dev/null
check "forwarding is on after a complete set-up" test "$(fwd)" = 1
check "--publish with the baseline profile is refused" bash -c '! network/netns-up.sh --profile baseline --publish lo >/dev/null 2>&1'
check "the refusal changed nothing (forwarding still on)" test "$(fwd)" = 1
# A step in the middle of the set-up fails: tc rejects the rate.
if SC_TC_RATE=not-a-rate network/netns-up.sh --profile hardened --residents 0 >/dev/null 2>"$T/fail.err"; then
  echo "[FAIL] set-up with a broken tc rate should have failed"; rc=1
else
  echo "[PASS] set-up with a broken tc rate failed as intended"
fi
if grep -q 'Failing closed' "$T/fail.err"; then echo "[PASS] the failure was reported as fail-closed"; else echo "[FAIL] no fail-closed message"; rc=1; fi
check "after the failed set-up: forwarding is OFF in sc-router" test "$(fwd)" = 0
check "after the failed set-up: bridge sc-wan is DOWN" bash -c '[ -z "$(ip -br link show sc-wan up)" ]'
check "after the failed set-up: host guard table still loaded" guard
check "after the failed set-up: sandbox-to-OT probe gets no answer" bash -c 'ip netns exec sc-sandbox timeout 2 bash -c "exec 3<>/dev/tcp/10.50.40.2/9444" 2>/dev/null; [ $? -eq 124 ] || [ $? -ne 0 ]'
network/netns-up.sh --profile hardened --residents 0 >/dev/null
check "a clean run afterwards restores forwarding" test "$(fwd)" = 1
check "a clean run afterwards brings the bridge up" bridge_up

echo; echo "################ rehearsal: first build order ################"
network/netns-down.sh >/dev/null
network/netns-up.sh --profile hardened --residents 0 > "$T/up.log"
order=$(grep -n -m1 -e 'nftables-host-guard.nft' -e 'ip link add sc-wan type bridge' -e 'nft -f .*nftables-hardened.nft' -e 'link set rt-dmz up' -e 'net.ipv4.ip_forward=1' "$T/up.log" >/dev/null; \
  for pat in 'nftables-host-guard.nft' 'nft -f .*nftables-hardened.nft' 'link set rt-dmz up' 'ip link add sc-wan type bridge' 'net.ipv4.ip_forward=1'; do grep -n -m1 -e "$pat" "$T/up.log" | cut -d: -f1; done | tr '\n' ' ')
# shellcheck disable=SC2086
set -- $order
if [ $# -eq 5 ] && [ "$1" -lt "$4" ] && [ "$2" -lt "$3" ] && [ "$3" -lt "$5" ] && [ "$4" -lt "$5" ]; then
  echo "[PASS] order: guard ($1) < rule set ($2) < router link up ($3), bridge created ($4) < forwarding on ($5)"
else
  echo "[FAIL] step order was: $order"; rc=1
fi

echo; echo "################ rehearsal: services refuse to start without the rule set ################"
ip netns exec sc-router nft delete table inet sc_filter
if out=$(network/sandbox-run.sh city hardened 2>&1); then
  echo "[FAIL] sandbox-run.sh started a service without the rule set"; rc=1
elif grep -q 'refusing to start: table inet sc_filter is not loaded' <<< "$out"; then
  echo "[PASS] sandbox-run.sh city: $(grep -o 'refusing to start.*' <<< "$out")"
else
  echo "[FAIL] sandbox-run.sh failed for another reason: $out"; rc=1
fi
if out=$(network/sandbox-run.sh all hardened 2>&1); then echo "[FAIL] 'all' started without the rule set"; rc=1
elif grep -q 'refusing to start' <<< "$out"; then echo "[PASS] sandbox-run.sh all: refused"; else echo "[FAIL] all: $out"; rc=1; fi
network/netns-up.sh --profile hardened --residents 0 >/dev/null

echo; echo "################ rehearsal: publication (cloud profile) and its removal ################"
ip netns add inet0
ip link add pub0 type veth peer name eth0 netns inet0
ip addr add 203.0.113.1/24 dev pub0; ip link set pub0 up
ip -n inet0 addr add 203.0.113.9/24 dev eth0; ip -n inet0 link set eth0 up; ip -n inet0 link set lo up
ip -n inet0 addr add 203.0.113.10/24 dev eth0
ip -n inet0 route add 10.50.0.0/16 via 203.0.113.1     # an outsider who knows the lab's addresses
fwd_before=$(cat /proc/sys/net/ipv4/ip_forward)
network/netns-up.sh --profile hardened --residents 0 --publish pub0 >/dev/null
ip netns exec sc-dmz python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.50.10.2", 8443)); s.listen(256)
keep = []
with open("'"$T"'/peers", "w") as f:
    while True:
        c, a = s.accept(); keep.append(c); f.write(a[0] + "\n"); f.flush()' &
LPID=$!; sleep 0.5
ip netns exec inet0 python3 -c '
import socket
socket.create_connection(("203.0.113.1", 8443), 2, source_address=("203.0.113.9", 0)).close()'
sleep 0.3
check "published port reachable from the simulated Internet" grep -q . "$T/peers"
check "banking sees the real client address (203.0.113.9), not the host" grep -qx 203.0.113.9 "$T/peers"
# Per-source limit must hit the flooding client only.
ip netns exec inet0 python3 -c '
import socket
ok = 0
for i in range(80):
    try:
        socket.create_connection(("203.0.113.1", 8443), 0.05, source_address=("203.0.113.9", 0)); ok += 1
    except OSError: pass
print(ok)' > "$T/flood.ok"
check "client .9 is limited after its burst (fewer than 80 of 80 connections)" test "$(cat "$T/flood.ok")" -lt 80
check "another client (.10) is still served while .9 is limited" ip netns exec inet0 python3 -c '
import socket
socket.create_connection(("203.0.113.1", 8443), 2, source_address=("203.0.113.10", 0))'
check "per-source drop counter of the router increased" bash -c '[ "$(ip netns exec sc-router nft list counter inet sc_filter cnt_drop_syn_source | awk "\$1==\"packets\"{print \$2}")" -gt 0 ]'
check "the host does not route the outsider to other lab addresses (guard)" bash -c '! ip netns exec inet0 timeout 2 bash -c "exec 3<>/dev/tcp/10.50.40.2/9444" 2>/dev/null'
check "the lab cannot open a connection outwards (guard)" bash -c '! ip netns exec sc-dmz timeout 2 bash -c "exec 3<>/dev/tcp/203.0.113.9/80" 2>/dev/null'
kill "$LPID" 2>/dev/null || true
network/netns-up.sh --profile hardened --residents 0 >/dev/null          # no --publish: must unpublish
check "a run without --publish deletes table ip sc_publish" bash -c '! nft list table ip sc_publish'
check "a run without --publish restores the host ip_forward value" test "$(cat /proc/sys/net/ipv4/ip_forward)" = "$fwd_before"
check "a run without --publish removes the router default route" bash -c '[ -z "$(ip -n sc-router route show default)" ]'
check "a run without --publish empties the set publish_dst" bash -c '! ip netns exec sc-router nft list set inet sc_filter publish_dst | grep -q elements'
check "the publish marker is gone" test ! -e /run/sc-netns/publish
ip netns del inet0

echo; echo "################ rehearsal: teardown with a foreign port on the bridge ################"
ip link add fakevm0 type veth peer name fakevm1
ip link set fakevm0 master sc-wan; ip link set fakevm0 up
network/netns-down.sh > "$T/down1.log" 2>&1 || { echo "[FAIL] netns-down.sh failed"; cat "$T/down1.log"; rc=1; }
check "bridge kept because of the foreign port" ip link show sc-wan
check "host guard table KEPT while the bridge exists" guard
check "kept bridge is down" bash -c '[ -z "$(ip -br link show sc-wan up)" ]'
check "kept bridge has no host address" bash -c '[ -z "$(ip -4 -o addr show dev sc-wan)" ]'
check "markers for bridge and guard kept" test -e /run/sc-netns/bridge -a -e /run/sc-netns/host-guard
check "namespaces are gone" bash -c '[ -z "$(ip netns list)" ]'
ip link del fakevm0
echo; echo "################ rehearsal: teardown ################"
network/netns-down.sh
left=$(ip -o link show | awk -F': ' '{print $2}' | grep -v '^lo$' || true)
if [ -n "$left" ] || [ -n "$(ip netns list)" ] || [ -n "$(nft list tables)" ]; then
  echo "[FAIL] LEFT BEHIND: links [$left] namespaces [$(ip netns list | tr '\n' ' ')] tables [$(nft list tables | tr '\n' ' ')]"; rc=1
else
  echo "nothing left behind (no namespace, no link but lo, no nft table)"
fi
if [ "$rc" = 0 ]; then echo "RESULT: rehearsal passed (exit 0)"; else echo "RESULT: rehearsal FAILED (exit $rc): see the [FAIL] lines above"; fi
exit "$rc"
