#!/usr/bin/env bash
# Starts the SmartCity services with plain java (no build tool).
#   ./run.sh <service> [profile] [args...]   one service in the foreground
#   ./run.sh all [profile]                   all five in the background, logs in <runDir>/logs/
#   ./run.sh stop [profile]                  stops what "all" started (only the PIDs it recorded)
#   ./run.sh provision [--force]           creates keys and certificates in <runDir>
# service: monitor | city | crypto | emergency | banking
# profile: hardened (default) | baseline, i.e. config/<profile>.properties
set -euo pipefail
cd "$(dirname "$0")"

CP="out/main:lib/h2-2.3.232.jar"
ORDER=(monitor city crypto emergency banking)   # start order: listeners before their clients
declare -A MAIN=(
  [monitor]=tr.smartcity.monitoring.MonitorMain
  [city]=tr.smartcity.city.CityMain
  [crypto]=tr.smartcity.crypto.CryptoMain
  [emergency]=tr.smartcity.emergency.EmergencyMain
  [banking]=tr.smartcity.banking.BankingMain
)

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# Prints the value of one key of the profile's config file.
cfg() { sed -n "s/^$1=//p" "$CONFIG" | tail -n 1; }

# Fails unless the project is built and the run directory is provisioned.
ready() {
  [ -d out/main ] || { echo "Not built: run ./build.sh first" >&2; exit 1; }
  [ -d "$RUN/ca" ] || { echo "No keys in $RUN: run ./run.sh provision first" >&2; exit 1; }
}

# True if the PID is alive and still is the service we started (guards against PID reuse).
ours() { [ -r "/proc/$1/cmdline" ] && tr '\0' ' ' < "/proc/$1/cmdline" | grep -q -- "${MAIN[$2]}"; }

[ $# -ge 1 ] || usage
WHAT=$1
PROFILE=${2:-hardened}
if [ "$WHAT" = provision ]; then PROFILE=hardened; fi   # both profiles share one runDir
CONFIG="config/$PROFILE.properties"
[ -f "$CONFIG" ] || { echo "Unknown profile: $PROFILE (no $CONFIG)" >&2; exit 2; }
RUN=$(cfg runDir)
RUN=${RUN:-run}
JAVA=(java "-Xmx$(cfg limit.heapMb)m" -cp "$CP")

case "$WHAT" in
  provision)
    [ -d out/main ] || ./build.sh
    exec java -cp "$CP" tr.smartcity.tools.Provision "$RUN" "${@:2}"
    ;;
  all)
    ready
    mkdir -p "$RUN/logs"
    for svc in "${ORDER[@]}"; do
      pidfile="$RUN/logs/$svc.pid"
      if [ -f "$pidfile" ] && ours "$(cat "$pidfile")" "$svc"; then
        echo "$svc is already running (pid $(cat "$pidfile")); run ./run.sh stop first" >&2
        exit 1
      fi
    done
    for svc in "${ORDER[@]}"; do
      extra=()
      # The monitor opens the Swing dashboard only when there is a display.
      if [ "$svc" = monitor ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then extra=(--headless); fi
      nohup "${JAVA[@]}" "${MAIN[$svc]}" "$CONFIG" "${extra[@]}" > "$RUN/logs/$svc.log" 2>&1 &
      echo $! > "$RUN/logs/$svc.pid"
      echo "started $svc (pid $!), log $RUN/logs/$svc.log"
      sleep 0.3
    done
    ;;
  stop)
    for svc in "${ORDER[@]}"; do
      pidfile="$RUN/logs/$svc.pid"
      [ -f "$pidfile" ] || continue
      pid=$(cat "$pidfile")
      if ours "$pid" "$svc"; then
        kill "$pid"
        echo "stopped $svc (pid $pid)"
      fi
      rm -f "$pidfile"
    done
    ;;
  *)
    [ -n "${MAIN[$WHAT]:-}" ] || usage
    ready
    exec "${JAVA[@]}" "${MAIN[$WHAT]}" "$CONFIG" "${@:3}"
    ;;
esac
