#!/usr/bin/env bash
# Packet capture for one experiment run: tcpdump inside the router namespace
# on the WAN-side, DMZ-side and OT-side interfaces, plus snapshots of the
# router's counters before and after, so a capture can be read against the
# rule that dropped the packets.
#
#   sudo network/capture.sh <name> [seconds]     capture (Ctrl-C stops when no time is given)
#        network/capture.sh filters              print the Wireshark / tshark recipes only
#        network/capture.sh <name> [seconds] --dry-run
#
# Writes to evidence/phase6/raw/ (git-ignored, not part of the zip):
#   <name>-wan.pcap   rt-wan : what the attacker and the residents send (before the ACL)
#   <name>-dmz.pcap   rt-dmz : what reaches banking (after the ACL and the limits)
#   <name>-ot.pcap    rt-ot  : what reaches the city (ports 9443 and 9444)
#   <name>-counters-before.txt, <name>-counters-after.txt   nft counters and tc statistics
#
# Environment:
#   SC_SNAPLEN   bytes kept per packet (default 256). 256 keeps the Ethernet,
#                IP and TCP headers with all options and the first TLS record
#                header (content type, version, length) including a complete
#                TLS alert, and keeps a 120 s flood capture at a manageable
#                size. Use SC_SNAPLEN=0 (whole packets) for the exploit runs.
#   SC_CAP_IFACES  interfaces and labels, default "rt-wan:wan rt-dmz:dmz rt-ot:ot"
#
# The capture filter is "ip or ip6 or arp": everything the lab can carry.
# Nothing relevant is excluded; in particular dropped packets are still
# captured on the arrival interface, because tcpdump taps before netfilter.
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

print_filters() {
  cat <<'TXT'

Wireshark display filters (same syntax for: tshark -r FILE -Y 'FILTER')
  SYN flood (connection attempts)      tcp.flags.syn == 1 && tcp.flags.ack == 0
  ... on the public port only          tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 8443
  Answered attempts (SYN-ACK)          tcp.flags.syn == 1 && tcp.flags.ack == 1
  Resets                               tcp.flags.reset == 1
  Retransmitted SYNs (drops upstream)  tcp.analysis.retransmission && tcp.flags.syn == 1
  UDP flood                            udp && !(udp.port == 9700)
  TLS handshakes started               tls.handshake.type == 1
  TLS alerts sent in clear             tls.record.content_type == 21
      (TLS 1.3 encrypts alerts after ServerHello: a refused client certificate
       or a closed session shows as one short "Application Data" record
       followed by FIN or RST, so pair this with: tcp.flags.fin == 1 || tcp.flags.reset == 1)
  Priority channel (override, telemetry)   tcp.port == 9444
  Normal actuation channel             tcp.port == 9443
  One attacker                         ip.src == 10.50.0.50
  Sandbox trying to leave              ip.src == 10.50.30.2 && tcp.flags.syn == 1 && tcp.flags.ack == 0
  Statistics > Conversations (TCP tab) and Statistics > I/O Graphs are the two screenshots per capture.

SYN rate, WAN side against DMZ side (results table, columns "SYN/s at WAN" and "SYN/s at DMZ"):
  tshark -r NAME-wan.pcap -q -z 'io,stat,1,tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==8443'
  tshark -r NAME-dmz.pcap -q -z 'io,stat,1,tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==8443'
      one row per second; the mean over the 120 s flood window is the reported value
  tshark -r NAME-wan.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==8443' | wc -l
      total SYNs; divide by the capture duration given by:
  capinfos -u -x -c NAME-wan.pcap        duration (s), average packet rate (packets/s), packet count

Latency of the priority channel from the capture (independent of the probe's own numbers):
  tshark -r NAME-ot.pcap -Y 'tcp.port == 9444 && tcp.analysis.ack_rtt' -T fields -e frame.time_relative -e tcp.analysis.ack_rtt
Sources seen during the flood:
  tshark -r NAME-wan.pcap -q -z endpoints,ip
TXT
}

[ $# -ge 1 ] || usage
NAME=
SECONDS_ARG=
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage ;;
    *) if [ -z "$NAME" ]; then NAME=$a; elif [ -z "$SECONDS_ARG" ]; then SECONDS_ARG=$a; else usage; fi ;;
  esac
done
[ -n "$NAME" ] || usage
if [ "$NAME" = filters ]; then print_filters; exit 0; fi
case "$NAME" in *[!A-Za-z0-9._-]*) die "name may contain letters, digits, dot, dash and underscore only";; esac
case "$SECONDS_ARG" in *[!0-9]*) die "seconds must be a number";; esac

need_root
need_tools ip nft tc
# tcpdump is the default; dumpcap (part of wireshark-cli) is used when tcpdump
# is not installed. Both write the same pcap format with the same filter.
if command -v tcpdump >/dev/null; then CAP_TOOL=tcpdump
elif command -v dumpcap >/dev/null; then CAP_TOOL=dumpcap
elif [ "$DRY_RUN" = 1 ]; then CAP_TOOL=tcpdump; note "(dry run: neither tcpdump nor dumpcap is installed here)"
else die "neither tcpdump nor dumpcap found (Manjaro: pacman -S tcpdump)"
fi
SNAPLEN=${SC_SNAPLEN:-256}
read -r -a CAP_IFACES <<< "${SC_CAP_IFACES:-rt-wan:wan rt-dmz:dmz rt-ot:ot}"
OUT=$SC_PROJECT/evidence/phase6/raw
# Created with the caller's identity; root then writes only regular files it
# names itself, and refuses a link where a capture file is to go.
run as_caller mkdir -p "$OUT"
[ "$DRY_RUN" = 1 ] || { [ -d "$OUT" ] && [ ! -L "$OUT" ] && [ ! -L "$SC_PROJECT/evidence" ] && [ ! -L "$SC_PROJECT/evidence/phase6" ]; } \
  || die "$OUT (or a directory above it) is a symbolic link"

snapshot() {
  local file=$OUT/$NAME-counters-$1.txt
  printf '+ counters and tc statistics -> %s\n' "$file"
  [ "$DRY_RUN" = 1 ] && return 0
  {
    echo "# $NAME, $1, $(date -Is), profile $(cat "$SC_STATE_DIR/profile" 2>/dev/null || echo unknown)"
    ip netns exec "$SC_ROUTER_NS" nft list ruleset
    for dev in rt-ot rt-safety; do
      echo "# tc $dev"
      ip netns exec "$SC_ROUTER_NS" tc -s qdisc show dev "$dev"
      ip netns exec "$SC_ROUTER_NS" tc -s class show dev "$dev"
    done
    echo "# conntrack entries: $(ip netns exec "$SC_ROUTER_NS" cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo n/a)"
  } > "$file"
}

PIDS=()
FILES=()
stop_capture() {
  trap - INT TERM EXIT
  echo
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -INT "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  snapshot after
  # Hand the files to the user who called sudo, so Wireshark opens them without root.
  # Only the files this run wrote, and never through a link (-h).
  if [ -n "${SUDO_UID:-}" ] && [ "$DRY_RUN" = 0 ]; then
    for f in "$OUT/$NAME"-*; do
      [ -f "$f" ] && [ ! -L "$f" ] && chown -h "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$f" 2>/dev/null || true
    done
  fi
  echo "Capture files:"
  for f in "${FILES[@]:-}"; do [ -f "$f" ] && ls -l "$f"; done
  if command -v capinfos >/dev/null && [ "$DRY_RUN" = 0 ]; then
    for f in "${FILES[@]:-}"; do [ -f "$f" ] && capinfos -u -x -c "$f" 2>/dev/null | sed 's/^/   /'; done
  fi
  print_filters | sed "s/NAME-/$NAME-/g"
}

snapshot before
step "$CAP_TOOL in $SC_ROUTER_NS, snaplen $SNAPLEN, ${SECONDS_ARG:-until Ctrl-C} s"
trap stop_capture INT TERM EXIT
for spec in "${CAP_IFACES[@]}"; do
  dev=${spec%%:*}; label=${spec##*:}
  file=$OUT/$NAME-$label.pcap
  [ ! -L "$file" ] || die "refusing $file: it is a symbolic link"
  FILES+=("$file")
  # -n no name lookups, -U flush per packet (file is complete if interrupted),
  # -B 16 MiB kernel buffer (fewer "dropped by kernel" under flood),
  # --immediate-mode off by default: batching is what a flood capture needs.
  if [ "$CAP_TOOL" = tcpdump ]; then
    cmd=(ip netns exec "$SC_ROUTER_NS" tcpdump -i "$dev" -n -U -B 16384 -s "$SNAPLEN" -w "$file" 'ip or ip6 or arp')
  else
    # -P classic pcap format, -B buffer in MiB, -q no packet counter on stderr
    cmd=(ip netns exec "$SC_ROUTER_NS" dumpcap -i "$dev" -P -q -B 16 -s "$SNAPLEN" -w "$file" -f 'ip or ip6 or arp')
  fi
  printf '+'; printf ' %q' "${cmd[@]}"; printf ' &\n'
  if [ "$DRY_RUN" = 0 ]; then
    "${cmd[@]}" 2> "$OUT/$NAME-$label.tcpdump.log" &
    PIDS+=($!)
  fi
done
if [ "$DRY_RUN" = 1 ]; then stop_capture; exit 0; fi
sleep 1
for p in "${PIDS[@]}"; do kill -0 "$p" 2>/dev/null || die "a capture process did not start; see $OUT/$NAME-*.tcpdump.log"; done
echo "capturing. Start the run now."
if [ -n "$SECONDS_ARG" ]; then sleep "$SECONDS_ARG"; else echo "Press Ctrl-C to stop."; wait; fi
stop_capture
grep -h 'dropped by kernel' "$OUT/$NAME-"*.tcpdump.log 2>/dev/null | sed 's/^/   tcpdump: /' || true
