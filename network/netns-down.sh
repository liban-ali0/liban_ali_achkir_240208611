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
# Fail closed: a published port is closed first, the router stops forwarding
# before it is removed, and the host guard table is deleted only after the
# bridge is gone. If the bridge has to stay (a foreign port and no --force),
# it is set down and loses its host addresses, and the guard table stays.
#
# Only objects marked in /run/sc-netns are removed. If that directory is gone
# (after a reboot the namespaces and the bridge are gone too), objects with
# the lab's names are removed after a warning. OS users, file ownership and
# the append-only flag are undone by "network/sandbox-run.sh cleanup".
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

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
for ns in "${SC_ALL_NS[@]}" "$SC_RES_NS"; do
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

step "2. Foreign ports on the bridge (checked before anything is removed)"
# While another device (the Kali VM NIC) is attached, the bridge is not
# deleted without --force, and then the guard table must stay as well.
KEEP_BRIDGE=0
if ip link show "$SC_WAN_BR" >/dev/null 2>&1; then
  ports=$(ip -o link show master "$SC_WAN_BR" 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -vx -e "$SC_WAN_HOST_IF" -e "$SC_RES_HOST_IF" | tr '\n' ' ' || true)
  if [ -n "${ports// /}" ]; then
    if [ "$FORCE" = 1 ]; then
      note "foreign port(s) on $SC_WAN_BR: $ports- removed with the bridge (--force)"
    else
      KEEP_BRIDGE=1
      note "WARNING: $SC_WAN_BR still has port(s): $ports(the Kali VM NIC?)."
      note "The bridge will be kept, set down and stripped of its host addresses; the guard table stays."
    fi
  else
    note "none"
  fi
  if ! ours bridge; then
    KEEP_BRIDGE=1
    note "$SC_WAN_BR was not created by netns-up.sh: it is kept (set down, lab addresses removed), the guard table stays"
  fi
else
  note "$SC_WAN_BR absent"
fi

step "3. Cloud publish table (a public port is closed first)"
if nft list table ip sc_publish >/dev/null 2>&1; then
  run nft delete table ip sc_publish
fi
if [ -f "$SC_STATE_DIR/ip_forward.old" ]; then
  run sysctl -qw "net.ipv4.ip_forward=$(cat "$SC_STATE_DIR/ip_forward.old")"
fi

step "4. Namespaces (their veth pairs, rule set and qdiscs go with them)"
# Forwarding is switched off first, so that no packet crosses the router
# while its namespace and rule set are being taken apart.
if ns_exists "$SC_ROUTER_NS"; then
  try ip netns exec "$SC_ROUTER_NS" sysctl -qw net.ipv4.ip_forward=0
fi
for ns in "${SC_ALL_NS[@]}" "$SC_RES_NS"; do
  if ! ns_exists "$ns"; then
    note "$ns absent"
  elif ours "ns.$ns"; then
    run ip netns del "$ns"
  else
    note "$ns was not created by netns-up.sh: left alone"
  fi
done

step "5. WAN bridge $SC_WAN_BR, then the host guard table"
for leftover in "$SC_WAN_HOST_IF" "$SC_RES_HOST_IF"; do
  if ip link show "$leftover" >/dev/null 2>&1; then
    run ip link del "$leftover"         # normally already gone with its namespace
  fi
done
if ip link show "$SC_WAN_BR" >/dev/null 2>&1; then
  if [ "$KEEP_BRIDGE" = 1 ]; then
    # Kept, but made useless as a path to the host: down, no host address,
    # no route. Whatever is still plugged into it reaches nothing.
    run ip link set "$SC_WAN_BR" down
    run ip -4 addr flush dev "$SC_WAN_BR"
    try ip route del "$SC_PREFIX.0.0/16" dev "$SC_WAN_BR"
  else
    run ip link set "$SC_WAN_BR" down
    run ip link del "$SC_WAN_BR"
  fi
fi
# The guard goes only when the bridge is verifiably gone.
if ip link show "$SC_WAN_BR" >/dev/null 2>&1 && [ "$DRY_RUN" = 0 ]; then
  note "bridge $SC_WAN_BR still exists: host guard table inet sc_wan_guard KEPT"
  note "detach the VM NIC (or shut the VM down) and run this script again, or pass --force"
elif nft list table inet sc_wan_guard >/dev/null 2>&1 && ours host-guard; then
  run nft delete table inet sc_wan_guard
elif [ "$DRY_RUN" = 1 ]; then
  note "(dry run: the guard table would be deleted only after the bridge is gone)"
fi

step "6. Host sysctl changed by netns-up.sh"
if [ -f "$SC_STATE_DIR/nf_log_all_netns.old" ]; then
  try sysctl -qw "net.netfilter.nf_log_all_netns=$(cat "$SC_STATE_DIR/nf_log_all_netns.old")"
else
  note "nothing recorded"
fi

step "7. State directory"
if ip link show "$SC_WAN_BR" >/dev/null 2>&1 && [ "$DRY_RUN" = 0 ]; then
  note "bridge still present: keeping the bridge and host-guard markers so that the next run removes both"
  find "$SC_STATE_DIR" -mindepth 1 ! -name bridge ! -name host-guard -delete 2>/dev/null || true
elif [ -d "$SC_STATE_DIR" ]; then
  run rm -rf "$SC_STATE_DIR"
fi

step "Done"
if [ "$DRY_RUN" = 0 ]; then
  left=$(ip netns list 2>/dev/null | awk '{print $1}' | grep '^sc-' | tr '\n' ' ' || true)
  note "namespaces left: ${left:-none}"
  if ip link show "$SC_WAN_BR" >/dev/null 2>&1; then
    note "bridge $SC_WAN_BR: still present (down, no host address)"
    if nft list table inet sc_wan_guard >/dev/null 2>&1; then note "host guard table: kept"; else note "host guard table: ABSENT while the bridge exists (it was never loaded: --no-host-guard?)"; fi
  else
    note "bridge $SC_WAN_BR: removed"
  fi
fi
