#!/usr/bin/env bash
# Removes what netns-up.sh created: the six namespaces (with them the veth
# links, addresses, routes, the router's rule set and its qdiscs), the WAN
# bridge, the host route to 10.50.0.0/16, the host guard and publish tables,
# and restores the host sysctls that were changed.
#
#   sudo network/netns-down.sh [--force] [--dry-run]
#
#   --force     also proceed when processes still run inside a namespace
#               (they are NOT killed: stop them first with
#               "network/sandbox-run.sh stop all") or when another interface
#               (the Kali VM NIC) is still a port of the bridge.
#   --dry-run   print every command, change nothing.
#
# Only objects marked in /run/sc-netns are removed. If that directory is gone
# (after a reboot the namespaces and the bridge are gone too), objects with
# the lab's names are removed after a warning. OS users, file ownership and
# the append-only flag are undone by "network/sandbox-run.sh cleanup".
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done
need_root
need_tools ip nft sysctl awk grep

HAVE_STATE=1
if [ ! -d "$SC_STATE_DIR" ]; then
  HAVE_STATE=0
  note "WARNING: $SC_STATE_DIR is missing; removing objects by name."
fi
# True if netns-up.sh recorded that it created the object (or no record exists at all).
ours() { [ "$HAVE_STATE" = 0 ] || [ -f "$SC_STATE_DIR/$1" ]; }

step "1. Check that nothing still runs inside the namespaces"
busy=0
for ns in "${SC_ALL_NS[@]}"; do
  ns_exists "$ns" || continue
  pids=$(ip netns pids "$ns" 2>/dev/null | tr '\n' ' ' || true)
  if [ -n "${pids// /}" ]; then
    note "$ns still has processes: $pids"
    busy=1
  fi
done
if [ "$busy" = 1 ] && [ "$FORCE" = 0 ] && [ "$DRY_RUN" = 0 ]; then
  die "stop the services first (sudo network/sandbox-run.sh stop all), or pass --force"
fi

step "2. Cloud publish table and host guard table"
if nft list table ip sc_publish >/dev/null 2>&1 && ours publish; then
  run nft delete table ip sc_publish
fi
if [ -f "$SC_STATE_DIR/ip_forward.old" ]; then
  run sysctl -qw "net.ipv4.ip_forward=$(cat "$SC_STATE_DIR/ip_forward.old")"
fi
if nft list table inet sc_wan_guard >/dev/null 2>&1 && ours host-guard; then
  run nft delete table inet sc_wan_guard
fi

step "3. Namespaces (their veth pairs, rule set and qdiscs go with them)"
for ns in "${SC_ALL_NS[@]}"; do
  if ! ns_exists "$ns"; then
    note "$ns absent"
  elif ours "ns.$ns"; then
    run ip netns del "$ns"
  else
    note "$ns was not created by netns-up.sh: left alone"
  fi
done

step "4. WAN bridge $SC_WAN_BR (its addresses and the 10.50.0.0/16 route go with it)"
if ip link show "$SC_WAN_HOST_IF" >/dev/null 2>&1; then
  run ip link del "$SC_WAN_HOST_IF"     # normally already gone with sc-router
fi
if ! ip link show "$SC_WAN_BR" >/dev/null 2>&1; then
  note "$SC_WAN_BR absent"
elif ours bridge; then
  ports=$(ip -o link show master "$SC_WAN_BR" 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -vx "$SC_WAN_HOST_IF" | tr '\n' ' ' || true)
  if [ -n "${ports// /}" ] && [ "$FORCE" = 0 ]; then
    note "WARNING: $SC_WAN_BR still has port(s): $ports(the Kali VM NIC?)."
    note "Bridge kept. Shut the VM down or detach its NIC, then run this script again, or pass --force."
  else
    run ip link set "$SC_WAN_BR" down
    run ip link del "$SC_WAN_BR"
  fi
else
  note "$SC_WAN_BR was not created by netns-up.sh: left alone"
  try ip route del "$SC_PREFIX.0.0/16" via "$SC_WAN_ROUTER_IP" dev "$SC_WAN_BR"
fi

step "5. Host sysctl changed by netns-up.sh"
if [ -f "$SC_STATE_DIR/nf_log_all_netns.old" ]; then
  try sysctl -qw "net.netfilter.nf_log_all_netns=$(cat "$SC_STATE_DIR/nf_log_all_netns.old")"
else
  note "nothing recorded"
fi

step "6. State directory"
if ip link show "$SC_WAN_BR" >/dev/null 2>&1 && [ "$DRY_RUN" = 0 ]; then
  note "bridge still present: keeping $SC_STATE_DIR/bridge so that the next run removes it"
  find "$SC_STATE_DIR" -mindepth 1 ! -name bridge -delete 2>/dev/null || true
elif [ -d "$SC_STATE_DIR" ]; then
  run rm -rf "$SC_STATE_DIR"
fi

step "Done"
if [ "$DRY_RUN" = 0 ]; then
  left=$(ip netns list 2>/dev/null | awk '{print $1}' | grep '^sc-' | tr '\n' ' ' || true)
  note "namespaces left: ${left:-none}"
  if ip link show "$SC_WAN_BR" >/dev/null 2>&1; then note "bridge $SC_WAN_BR: still present"; else note "bridge $SC_WAN_BR: removed"; fi
fi
