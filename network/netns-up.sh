#!/usr/bin/env bash
# Builds the netns profile of spec 5.2: six network namespaces (five zones
# and a router), the WAN bridge the Kali VM joins, addresses, routes, kernel
# settings, then the router's nftables rule set and tc configuration.
#
#   sudo network/netns-up.sh [--profile hardened|baseline] [--residents N]
#                            [--publish IFACE] [--no-host-guard] [--dry-run]
#
#   --profile P       rule set and QoS to load (default hardened). Running the
#                     script again with the other profile switches profile.
#   --residents N     also give the host N extra WAN addresses 10.50.0.101..
#                     (default 50, 0 = none), so that the legitimate load
#                     generator can use one source address per resident and
#                     the per-source limits are measured as a resident behind
#                     their own address would meet them.
#   --publish IFACE   cloud profile only (Task 1.B): DNAT tcp/8443 arriving on
#                     the host interface IFACE to banking and masquerade it
#                     onto the WAN bridge. Never needed for the local Kali runs.
#   --no-host-guard   do not install the host-side guard table (see below).
#   --dry-run         print every command, change nothing (no root needed).
#
# Idempotent: every step checks or uses "replace". netns-down.sh removes
# exactly what this script created (it keeps markers in /run/sc-netns).
#
# Layers: links and the bridge are Layer 2; addresses, routes, forwarding and
# reverse-path filtering are Layer 3; SYN cookies are Layer 4. The filtering
# policy is in nftables-<profile>.nft, the queuing in tc-qos.sh.
#
# Host guard: the bridge sc-wan gives the Kali VM a path to the host itself
# (10.50.0.254). The table inet sc_wan_guard (nftables-host-guard.nft) drops
# everything the VM sends to host services and stops the host from routing
# for it, so an attack tool pointed at the wrong address cannot leave the lab.
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

PROFILE=hardened
RESIDENTS=50
PUBLISH_IF=
HOST_GUARD=1
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) [ $# -ge 2 ] || usage; PROFILE=$2; shift 2 ;;
    --profile=*) PROFILE=${1#*=}; shift ;;
    --residents) [ $# -ge 2 ] || usage; RESIDENTS=$2; shift 2 ;;
    --residents=*) RESIDENTS=${1#*=}; shift ;;
    --publish) [ $# -ge 2 ] || usage; PUBLISH_IF=$2; shift 2 ;;
    --publish=*) PUBLISH_IF=${1#*=}; shift ;;
    --no-host-guard) HOST_GUARD=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done
check_profile "$PROFILE"
case "$RESIDENTS" in ''|*[!0-9]*) die "--residents needs a number";; esac
[ "$RESIDENTS" -le 150 ] || die "--residents: at most 150 (10.50.0.101 to 10.50.0.250)"
need_root
need_tools ip nft tc sysctl awk grep
NFT_FILE="$SC_NET_DIR/nftables-$PROFILE.nft"
[ -f "$NFT_FILE" ] || die "missing $NFT_FILE"

# Remembers that this run created something, for netns-down.sh.
mark() { run touch "$SC_STATE_DIR/$1"; }

step "0. Pre-flight"
# Refuse to run if the host already uses 10.50.0.0/16 on another interface.
clash=$(ip -4 -o addr show | awk -v p="^$SC_PREFIX\\\\." '$4 ~ p {print $2}' | grep -vx "$SC_WAN_BR" || true)
[ -z "$clash" ] || die "the host already has an address in $SC_PREFIX.0.0/16 on: $clash"
if [ -r /proc/sys/net/bridge/bridge-nf-call-iptables ] && [ "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables)" = 1 ]; then
  note "WARNING: br_netfilter is active (net.bridge.bridge-nf-call-iptables=1, usually set by Docker)."
  note "Frames bridged between the Kali VM and the router then also pass the host's own"
  note "FORWARD chains; a host policy of drop there (Docker installs one) blocks the lab."
  note "If Kali cannot reach 10.50.0.1: sysctl -w net.bridge.bridge-nf-call-iptables=0"
  note "(this changes Docker networking until it is set back to 1; the script does not do it)."
fi
run mkdir -p "$SC_STATE_DIR"

step "1. Namespaces (one per zone, plus the router), loopback up, IPv6 off"
for ns in "${SC_ALL_NS[@]}"; do
  if ns_exists "$ns"; then
    note "$ns exists"
  else
    run ip netns add "$ns"
    mark "ns.$ns"
  fi
  run ip -n "$ns" link set lo up
  # The lab is IPv4 only. With IPv6 off there is no second, unfiltered path.
  nsx "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
done

step "2. Zone links: veth pair router <-> zone, router .1, service .2, default route via the router"
for zone in "${SC_ZONES[@]}"; do
  ns=${SC_ZONE_NS[$zone]}
  net=$SC_PREFIX.${SC_ZONE_NET[$zone]}
  rif=rt-$zone
  if ip -n "$SC_ROUTER_NS" link show "$rif" >/dev/null 2>&1; then
    note "$rif exists"
  else
    run ip link add "$rif" netns "$SC_ROUTER_NS" type veth peer name eth0 netns "$ns"
  fi
  run ip -n "$SC_ROUTER_NS" addr replace "$net.1/24" dev "$rif"
  run ip -n "$ns" addr replace "$net.2/24" dev eth0
  run ip -n "$SC_ROUTER_NS" link set "$rif" up
  run ip -n "$ns" link set eth0 up
  run ip -n "$ns" route replace default via "$net.1" dev eth0
done

step "3. Officer / probe station: second address $SC_PROBE_IP in sc-safety"
# Added after .2, so .2 stays the primary address (the source of the
# emergency service's own connections to the city). A client that wants to
# be the officer station must bind $SC_PROBE_IP explicitly (probe.host).
run ip -n sc-safety addr replace "$SC_PROBE_IP/24" dev eth0

step "4. WAN: host bridge $SC_WAN_BR ($SC_PREFIX.0.0/24), router $SC_WAN_ROUTER_IP, host $SC_WAN_HOST_IP"
if ip link show "$SC_WAN_BR" >/dev/null 2>&1; then
  note "$SC_WAN_BR exists"
else
  # No spanning tree and no forwarding delay: the bridge has no redundant path.
  run ip link add "$SC_WAN_BR" type bridge stp_state 0 forward_delay 0
  mark "bridge"
fi
run ip addr replace "$SC_WAN_HOST_IP/24" dev "$SC_WAN_BR"
run ip link set "$SC_WAN_BR" up
if ip link show "$SC_WAN_HOST_IF" >/dev/null 2>&1; then
  note "$SC_WAN_HOST_IF exists"
else
  run ip link add "$SC_WAN_HOST_IF" type veth peer name "$SC_WAN_RT_IF" netns "$SC_ROUTER_NS"
fi
run ip link set "$SC_WAN_HOST_IF" master "$SC_WAN_BR"
run ip link set "$SC_WAN_HOST_IF" up
run ip -n "$SC_ROUTER_NS" addr replace "$SC_WAN_ROUTER_IP/24" dev "$SC_WAN_RT_IF"
run ip -n "$SC_ROUTER_NS" link set "$SC_WAN_RT_IF" up
# The host is the "legitimate resident" side of the WAN: it reaches the zones
# only through the router, like Kali. The router has no default route, so
# nothing in the lab can reach the host's other networks or the Internet.
run ip route replace "$SC_PREFIX.0.0/16" via "$SC_WAN_ROUTER_IP" dev "$SC_WAN_BR"
if [ "$RESIDENTS" -gt 0 ]; then
  note "resident source addresses $SC_PREFIX.0.101 .. $SC_PREFIX.0.$((100 + RESIDENTS)) on $SC_WAN_BR"
  for ((i = 1; i <= RESIDENTS; i++)); do
    if [ "$DRY_RUN" = 1 ] && [ "$i" -gt 2 ]; then
      note "(dry run: $((RESIDENTS - 2)) more 'ip addr replace' lines not shown)"; break
    fi
    run ip addr replace "$SC_PREFIX.0.$((100 + i))/24" dev "$SC_WAN_BR"
  done
fi

step "5. Router kernel settings (Layer 3 and 4)"
nsx "$SC_ROUTER_NS" sysctl -qw net.ipv4.ip_forward=1
# SYN cookies protect listening sockets; the router has none, so this value
# only documents intent. The setting that matters is in sc-dmz (step 6).
nsx "$SC_ROUTER_NS" sysctl -qw net.ipv4.tcp_syncookies=1
nsx "$SC_ROUTER_NS" sysctl -qw net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.all.send_redirects=0 \
  net.ipv4.conf.all.accept_source_route=0
# Reverse-path filter: strict in hardened (a packet must arrive on the
# interface its source is routed to), off in baseline so that spoofed floods
# are really forwarded and their cost is measured. The effective value per
# interface is max(all, interface), so both are set.
if [ "$PROFILE" = hardened ]; then rpf=1; else rpf=0; fi
nsx "$SC_ROUTER_NS" sysctl -qw "net.ipv4.conf.all.rp_filter=$rpf" "net.ipv4.conf.default.rp_filter=$rpf"
for rif in "$SC_WAN_RT_IF" rt-dmz rt-safety rt-sandbox rt-ot rt-mgmt; do
  nsx "$SC_ROUTER_NS" sysctl -qw "net.ipv4.conf.$rif.rp_filter=$rpf"
done

step "6. Zone kernel settings: SYN cookies where the listeners are"
# tcp_syncookies is per namespace and acts on the listening socket, i.e. in
# sc-dmz for banking:8443. Hardened: on. Baseline: off for the public zone,
# so a SYN flood fills the SYN queue as it would on an unprotected server.
for zone in "${SC_ZONES[@]}"; do
  ns=${SC_ZONE_NS[$zone]}
  if [ "$PROFILE" = baseline ] && [ "$zone" = dmz ]; then sc=0; else sc=1; fi
  nsx "$ns" sysctl -qw "net.ipv4.tcp_syncookies=$sc"
done

step "7. Router rule set: $NFT_FILE"
# The file replaces the whole table inet sc_filter atomically.
nsx "$SC_ROUTER_NS" nft -f "$NFT_FILE"
# Connection tracking strictness. Hardened: a TCP flow must start with a SYN
# (no mid-stream pick-up), so ACK floods are "invalid" and dropped. The key
# exists only once conntrack is active in the namespace, hence after the load.
if [ "$PROFILE" = hardened ]; then loose=0; else loose=1; fi
try ip netns exec "$SC_ROUTER_NS" sysctl -qw "net.netfilter.nf_conntrack_tcp_loose=$loose"
# Both profiles: forget closed connections after 5 s instead of 120 s
# (TIME_WAIT) and 10 s (CLOSE). The table then holds connections in use, and
# the per-source connection count of the hardened profile does not charge a
# client for connections it closed long ago.
try ip netns exec "$SC_ROUTER_NS" sysctl -qw net.netfilter.nf_conntrack_tcp_timeout_time_wait=5 \
  net.netfilter.nf_conntrack_tcp_timeout_close=5

step "8. Router QoS: tc-qos.sh apply --profile $PROFILE"
if [ "$DRY_RUN" = 1 ]; then
  "$SC_NET_DIR/tc-qos.sh" apply --profile "$PROFILE" --dry-run     # prints its own commands
else
  run "$SC_NET_DIR/tc-qos.sh" apply --profile "$PROFILE"
fi

step "9. Kernel log of dropped packets from namespaces"
# nftables "log" statements inside a namespace reach the kernel log only if
# this host-wide switch is on. The old value is restored by netns-down.sh.
if [ -r /proc/sys/net/netfilter/nf_log_all_netns ]; then
  if [ ! -f "$SC_STATE_DIR/nf_log_all_netns.old" ]; then
    old=$(cat /proc/sys/net/netfilter/nf_log_all_netns)
    if [ "$DRY_RUN" = 0 ]; then echo "$old" > "$SC_STATE_DIR/nf_log_all_netns.old"; fi
    note "previous value $old saved"
  fi
  try sysctl -qw net.netfilter.nf_log_all_netns=1
else
  note "net.netfilter.nf_log_all_netns not present (nf_log not loaded): counters still work, log lines may be missing"
fi

step "10. Host guard table (keeps the Kali VM away from the host and from other networks)"
if [ "$HOST_GUARD" = 1 ]; then
  run nft -f "$SC_NET_DIR/nftables-host-guard.nft"
  mark "host-guard"
else
  note "skipped (--no-host-guard)"
fi

if [ -n "$PUBLISH_IF" ]; then
  step "11. Cloud publish: tcp/8443 on $PUBLISH_IF -> $SC_BANKING_IP:8443 (source rewritten to $SC_WAN_HOST_IP)"
  [ "$DRY_RUN" = 1 ] || ip link show "$PUBLISH_IF" >/dev/null 2>&1 || die "no such interface: $PUBLISH_IF"
  if [ ! -f "$SC_STATE_DIR/ip_forward.old" ] && [ "$DRY_RUN" = 0 ]; then
    cat /proc/sys/net/ipv4/ip_forward > "$SC_STATE_DIR/ip_forward.old"
  fi
  run sysctl -qw net.ipv4.ip_forward=1
  # The router accepts WAN sources from 10.50.0.0/24 only and has no default
  # route, so the public client address is replaced by the host's WAN address.
  # Consequence, stated in the report: in the cloud profile the per-source
  # limits of the router see one source. The cloud VM is not flooded.
  printf '+ nft -f - (table ip sc_publish)\n'
  publish_rules="
table ip sc_publish
delete table ip sc_publish
table ip sc_publish {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname \"$PUBLISH_IF\" tcp dport 8443 counter dnat to $SC_BANKING_IP comment \"public 8443 -> banking\"
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname \"$SC_WAN_BR\" ip daddr $SC_BANKING_IP tcp dport 8443 counter snat to $SC_WAN_HOST_IP comment \"appear as the WAN host\"
  }
}"
  printf '%s\n' "$publish_rules" | sed 's/^/    /'
  if [ "$DRY_RUN" = 0 ]; then printf '%s\n' "$publish_rules" | nft -f -; fi
  mark "publish"
fi

if [ "$DRY_RUN" = 0 ]; then echo "$PROFILE" > "$SC_STATE_DIR/profile"; fi

step "Done: profile $PROFILE"
if [ "$DRY_RUN" = 0 ]; then
  for ns in "${SC_ALL_NS[@]}"; do
    printf '%-11s ' "$ns"; ip -n "$ns" -4 -br addr show scope global | awk '{printf "%s %s %s %s  ", $1, $3, $4, $5} END {print ""}'
  done
  printf '%-11s ' "host"; ip -4 -br addr show dev "$SC_WAN_BR" | awk '{print $1, $3, "(+" NF-3 " more)"}'
fi
cat <<MSG

Next:
  Kali VM: attach one NIC to the bridge $SC_WAN_BR, then inside Kali
      sudo ip addr add $SC_KALI_IP/24 dev eth1 && sudo ip link set eth1 up
      sudo ip route add $SC_PREFIX.0.0/16 via $SC_WAN_ROUTER_IP
  Services:  sudo network/sandbox-run.sh prepare && sudo network/sandbox-run.sh all $PROFILE
  Checks:    sudo network/verify-isolation.sh
  Evidence:  sudo ip netns exec $SC_ROUTER_NS nft list ruleset ; sudo network/tc-qos.sh show
MSG
