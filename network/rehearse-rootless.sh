#!/usr/bin/env bash
# Rehearsal of the network part WITHOUT root and without touching the host:
# the whole lab (namespaces, bridge, rule set, tc, probes) is built inside a
# private user + network + mount namespace made with "unshare -Urnm" and is
# gone when the script ends. Inside that namespace the "host" is an empty
# network namespace, so nothing here can reach a real interface.
#
#   network/rehearse-rootless.sh [hardened|baseline|both]     (default both)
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
# Needs: unprivileged user namespaces (kernel.unprivileged_userns_clone=1),
# unshare, mount, ip, nft, tc, python3.
set -euo pipefail
cd "$(dirname "$0")/.."

WHAT=${1:-both}
case "$WHAT" in hardened|baseline) PROFILES=("$WHAT") ;; both) PROFILES=(hardened baseline) ;; *) sed -n '2,8p' "$0" >&2; exit 2 ;; esac
for t in unshare mount ip nft tc python3; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 1; }; done

if [ "${SC_REHEARSAL_INNER:-0}" != 1 ]; then
  exec unshare -Urnm env SC_REHEARSAL_INNER=1 "$0" "$@"
fi

# ---- from here on: uid 0 of a private user namespace, empty network namespace ----
mount -t tmpfs tmpfs /run          # private /run for /run/netns and /run/sc-netns
ip link set lo up
rc=0
T=$(mktemp -d)                     # scratch files of the checks below
trap 'rm -rf "$T"' EXIT
for p in "${PROFILES[@]}"; do
  echo; echo "################ rehearsal: profile $p ################"
  network/netns-up.sh --profile "$p" --residents 3
  network/verify-isolation.sh --network-only --with-listeners || rc=1
  network/tc-qos.sh show | sed -n '1,40p'
done
echo; echo "################ rehearsal: idempotence (second netns-up, same profile) ################"
network/netns-up.sh --profile "${PROFILES[-1]}" --residents 3 >/dev/null && echo "second run OK"

check() { # check <description> <command...>: the command must succeed
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then echo "[PASS] $what"; else echo "[FAIL] $what"; rc=1; fi
}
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
  echo "LEFT BEHIND: links [$left] namespaces [$(ip netns list | tr '\n' ' ')] tables [$(nft list tables | tr '\n' ' ')]"; rc=1
else
  echo "nothing left behind (no namespace, no link but lo, no nft table)"
fi
exit $rc
