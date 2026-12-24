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
# works, and netns-down.sh leaves nothing behind.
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
for p in "${PROFILES[@]}"; do
  echo; echo "################ rehearsal: profile $p ################"
  network/netns-up.sh --profile "$p" --residents 3
  network/verify-isolation.sh --network-only --with-listeners || rc=1
  network/tc-qos.sh show | sed -n '1,40p'
done
echo; echo "################ rehearsal: idempotence (second netns-up, same profile) ################"
network/netns-up.sh --profile "${PROFILES[-1]}" --residents 3 >/dev/null && echo "second run OK"
echo; echo "################ rehearsal: teardown ################"
network/netns-down.sh
left=$(ip -o link show | awk -F': ' '{print $2}' | grep -v '^lo$' || true)
if [ -n "$left" ] || [ -n "$(ip netns list)" ] || [ -n "$(nft list tables)" ]; then
  echo "LEFT BEHIND: links [$left] namespaces [$(ip netns list | tr '\n' ' ')] tables [$(nft list tables | tr '\n' ' ')]"; rc=1
else
  echo "nothing left behind (no namespace, no link but lo, no nft table)"
fi
exit $rc
