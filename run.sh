#!/usr/bin/env bash
# Starts the SmartCity services with plain java (no build tool).
#   ./run.sh <service> [profile] [args...]   one service in the foreground
#   ./run.sh monitor [profile] --headless    the monitor without its dashboard window
#   ./run.sh all [profile]                   all five in the background, logs in <runDir>/logs/
#   ./run.sh stop [profile]                  stops what "all" started (only the PIDs it recorded)
#   ./run.sh probe [profile] --seconds N [--csv dir] [--telemetry]
#                                            availability probe; needs the services running
#   ./run.sh provision [profile] [--force]   creates keys and certificates in <runDir>
#   ./run.sh cacert [profile] <out.pem>      writes the project CA certificate (public) as PEM,
#                                            e.g. for curl --cacert <out.pem> https://127.0.10.1:8443/...
#   ./run.sh legacy [--dry-run] [--send-existing]
#                                            bonus: mails BANKA.TXT when it changes (docs/report/12-legacy.md)
# service: monitor | city | crypto | emergency | banking
# profile: hardened (default) | baseline, i.e. config/<profile>.properties, or a path
#          to another properties file (for example one with its own runDir)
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

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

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
shift
# "cacert <out.pem>" has no profile word: the file name must not be taken for one.
if [ "$WHAT" = cacert ] && [ $# -eq 1 ]; then set -- hardened "$1"; fi
# The profile is optional: the next word is one unless it is an option.
PROFILE=hardened
if [ $# -ge 1 ] && [ "${1#-}" = "$1" ]; then PROFILE=$1; shift; fi
if [ -f "$PROFILE" ]; then CONFIG=$PROFILE; else CONFIG="config/$PROFILE.properties"; fi
[ -f "$CONFIG" ] || { echo "Unknown profile: $PROFILE (no $CONFIG)" >&2; exit 2; }
RUN=$(cfg runDir)
RUN=${RUN:-run}
JAVA=(java "-Xmx$(cfg limit.heapMb)m" -cp "$CP")

case "$WHAT" in
  provision)
    [ -d out/main ] || ./build.sh
    exec java -cp "$CP" tr.smartcity.tools.Provision "$RUN" "$@"
    ;;
  cacert)
    # The CA certificate is public. It is read from the bank's trust store, whose
    # password is in tls.pass beside it (passed to keytool as a file, never on the command line).
    [ $# -eq 1 ] || usage
    [ -f "$RUN/banking/trust.p12" ] || { echo "No keys in $RUN: run ./run.sh provision first" >&2; exit 1; }
    keytool -exportcert -rfc -alias ca -storetype PKCS12 -keystore "$RUN/banking/trust.p12" \
      -storepass:file "$RUN/banking/tls.pass" -file "$1"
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
      sleep 0.5   # the monitor and the city are listening before their clients start
    done
    ;;
  stop)
    # Reverse start order, and the monitor only after the city has exited, so its final checkpoint is witnessed.
    for ((i = ${#ORDER[@]} - 1; i >= 0; i--)); do
      svc=${ORDER[$i]}
      pidfile="$RUN/logs/$svc.pid"
      [ -f "$pidfile" ] || continue
      pid=$(cat "$pidfile")
      if ours "$pid" "$svc"; then
        kill "$pid"
        echo "stopped $svc (pid $pid)"
        if [ "$svc" = city ]; then
          # The city delivers its final checkpoint while it shuts down: give it up to 5 s.
          for _ in $(seq 50); do [ -d "/proc/$pid" ] || break; sleep 0.1; done
        fi
      fi
      rm -f "$pidfile"
    done
    ;;
  probe)
    ready
    exec java -cp "$CP" tr.smartcity.tools.AvailabilityProbe --config "$CONFIG" "$@"
    ;;
  legacy)
    # Needs no keys and no profile: its settings come from the environment (LEGACY_DIR, SMTP_*, MAIL_*).
    [ -d out/main ] || ./build.sh
    exec java -cp "$CP" tr.smartcity.legacy.LegacyMain "$@"
    ;;
  *)
    [ -n "${MAIN[$WHAT]:-}" ] || usage
    ready
    exec "${JAVA[@]}" "${MAIN[$WHAT]}" "$CONFIG" "$@"
    ;;
esac
