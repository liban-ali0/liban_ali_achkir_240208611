#!/usr/bin/env bash
# Queuing on the router's interfaces towards the OT and Safety zones
# (Layer 2/3 egress scheduling, classified on Layer 4 ports): the
# "QoS-guaranteed internal channel" of constraint 2.
#
#   sudo network/tc-qos.sh apply [--profile hardened|baseline] [--dry-run]
#   sudo network/tc-qos.sh show          statistics per qdisc, class and filter
#   sudo network/tc-qos.sh clear         back to the kernel default qdisc
#
# Environment:
#   SC_TC_RATE    egress rate per interface, default 50mbit; "none" = no shaping
#   SC_TC_IFACES  router interfaces to configure, default "rt-ot rt-safety"
#
# Why a shaper is needed at all. A priority qdisc only reorders packets that
# are waiting in it. A veth link has no bit rate: the kernel hands every
# packet to the peer at once, the queue is always empty, and "prio" alone
# would change nothing that can be measured. A real link (the 100 Mbit/s or
# slower field links of an OT network) is a bottleneck, and its queue is where
# an Emergency Override waits behind bulk traffic. So each interface first
# gets an HTB class with a fixed rate (50 Mbit/s by default) that makes the
# virtual link behave like a real one, and the scheduling decision is taken
# in the queue below that class.
#
# hardened:  htb 1: (rate R)  ->  prio 10: with three strict bands
#              band 0 (10:1)  tcp 9444 (city priority listener: Emergency
#                             Override, telemetry) and tcp 9543 (officer to
#                             emergency), both directions, and ARP
#              band 1 (10:2)  tcp 9443 (payment-driven actuation), both directions
#              band 2 (10:3)  everything else
#            "prio" is strict: band 1 is served only when band 0 is empty.
#            That is the wanted behaviour here, since band 0 carries a few
#            small requests per second and cannot starve the others. HTB with
#            one class per traffic type would also work, but it shares by
#            rate, and what the override needs is to go first, not a share.
#            ARP goes into band 0 because a starved ARP reply would make the
#            neighbour entry expire and stall the priority traffic too.
#            Bands 1 and 2 use fq_codel, so one bulk flow cannot hold the
#            band's queue; band 0 uses a short pfifo.
# baseline:  tbf (rate R) with a single pfifo: the same bottleneck, one
#            queue, first in first out, no classes. The rate is kept so that
#            the two profiles differ in scheduling only.
#
# Scope: the router forwards. Traffic that never crosses the router (officer
# station to emergency:9543, same LAN) is not affected by this script.
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

RATE=${SC_TC_RATE:-50mbit}
read -r -a IFACES <<< "${SC_TC_IFACES:-rt-ot rt-safety}"
PRIO_HIGH=(9444 9543)
PRIO_MID=(9443)

[ $# -ge 1 ] || usage
ACTION=$1; shift
PROFILE=
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) [ $# -ge 2 ] || usage; PROFILE=$2; shift 2 ;;
    --profile=*) PROFILE=${1#*=}; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

need_tools ip tc
rtc() { run ip netns exec "$SC_ROUTER_NS" tc "$@"; }

# flower filters on the prio qdisc: a TCP port, as destination and as source.
port_filters() {
  local dev=$1 band=$2 pref=$3 port
  shift 3
  for port in "$@"; do
    rtc filter add dev "$dev" parent 10: protocol ip pref "$pref" flower ip_proto tcp dst_port "$port" classid "10:$band"
    pref=$((pref + 1))
    rtc filter add dev "$dev" parent 10: protocol ip pref "$pref" flower ip_proto tcp src_port "$port" classid "10:$band"
    pref=$((pref + 1))
  done
}

apply_hardened() {
  local dev=$1
  if [ "$RATE" = none ]; then
    # No bottleneck: the bands exist and count packets, but nothing ever waits.
    rtc qdisc replace dev "$dev" root handle 10: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
  else
    rtc qdisc replace dev "$dev" root handle 1: htb default 10
    rtc class replace dev "$dev" parent 1: classid 1:10 htb rate "$RATE" ceil "$RATE" quantum 1514
    # priomap all 2: the TOS byte of a packet never selects a band, only the filters do.
    rtc qdisc replace dev "$dev" parent 1:10 handle 10: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
  fi
  rtc qdisc replace dev "$dev" parent 10:1 handle 101: pfifo limit 200
  rtc qdisc replace dev "$dev" parent 10:2 handle 102: fq_codel
  rtc qdisc replace dev "$dev" parent 10:3 handle 103: fq_codel
  port_filters "$dev" 1 10 "${PRIO_HIGH[@]}"
  port_filters "$dev" 2 30 "${PRIO_MID[@]}"
  rtc filter add dev "$dev" parent 10: protocol arp pref 50 matchall classid 10:1
}

apply_baseline() {
  local dev=$1
  if [ "$RATE" = none ]; then
    rtc qdisc replace dev "$dev" root handle 1: pfifo limit 1000
  else
    rtc qdisc replace dev "$dev" root handle 1: tbf rate "$RATE" burst 64kb latency 100ms
    rtc qdisc replace dev "$dev" parent 1:1 handle 10: pfifo limit 1000
  fi
}

clear_dev() {
  # Deleting the root qdisc restores the default (noqueue on veth) and removes
  # classes and filters. Nothing to delete if the default is still in place.
  local current
  current=$(ip netns exec "$SC_ROUTER_NS" tc qdisc show dev "$1" 2>/dev/null || true)
  if grep -qE '^qdisc (htb|prio|tbf|pfifo|fq_codel) [0-9a-f]+: root' <<< "$current"; then
    rtc qdisc del dev "$1" root
  elif [ "$DRY_RUN" = 1 ]; then
    note "(dry run: would delete the root qdisc of $1 if one is configured)"
  fi
}

case "$ACTION" in
  apply)
    [ -n "$PROFILE" ] || PROFILE=hardened
    check_profile "$PROFILE"
    need_root
    for dev in "${IFACES[@]}"; do
      step "tc $PROFILE on $dev (rate $RATE)"
      clear_dev "$dev"
      "apply_$PROFILE" "$dev"
    done
    ;;
  clear)
    need_root
    for dev in "${IFACES[@]}"; do
      step "tc clear on $dev"
      clear_dev "$dev"
    done
    ;;
  show)
    need_root
    echo "tc statistics in $SC_ROUTER_NS at $(date -Is)"
    echo "(hardened: class 10:1 = tcp 9444/9543 + ARP, 10:2 = tcp 9443, 10:3 = the rest; 'Sent' per band is the evidence)"
    for dev in "${IFACES[@]}"; do
      step "$dev: qdiscs"
      rtc -s qdisc show dev "$dev"
      step "$dev: classes"
      rtc -s class show dev "$dev"
      step "$dev: filters on the prio qdisc"
      try ip netns exec "$SC_ROUTER_NS" tc -s filter show dev "$dev" parent 10:
    done
    ;;
  *) usage ;;
esac
