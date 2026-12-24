#!/usr/bin/env bash
# OS-level sandboxing of the five services (spec 5.1.1). Each service runs as
# a transient systemd unit sc-<service>: its own unprivileged user, its own
# network namespace, no Linux capability, a read-only file system in which
# only its own run/<service> directory is writable and no other service's
# directory exists, and cgroup limits on memory, CPU and tasks.
#
#   sudo network/sandbox-run.sh prepare                 users, ownership of run/*
#   sudo network/sandbox-run.sh <service>|all [profile] [--gui]   start
#   sudo network/sandbox-run.sh stop <service>|all
#   sudo network/sandbox-run.sh status [<service>]
#   sudo network/sandbox-run.sh logs <service> [journalctl options]
#   sudo network/sandbox-run.sh probe [profile] -- --seconds N [--csv run/officer/DIR]
#                                  availability probe (tools.AvailabilityProbe) as the
#                                  officer station: user sc-probe, sc-safety, 10.50.20.9
#   sudo network/sandbox-run.sh exec <service>|probe [profile] -- <command...>
#                                  run a command in the same sandbox (foreground)
#   sudo network/sandbox-run.sh reset-bank [profile]          fresh demo accounts (see below)
#   sudo network/sandbox-run.sh seal-audit | unseal-audit     chattr +a / -a on run/city/audit.log
#   sudo network/sandbox-run.sh cleanup [--remove-users]      undo prepare
#        network/sandbox-run.sh unit-file <service> [profile] print the equivalent unit file
#   Add --dry-run to any command to print what would be run (no root needed).
#
#   service: monitor | city | crypto | emergency | banking
#   profile: hardened (default, config/netns.properties) |
#            baseline (config/netns-baseline.properties)
#   probe:   pseudo service for the officer / probe station: user sc-probe,
#            namespace sc-safety, directory run/officer (exec only)
#
# Limits per service (hardened):
#   service    namespace   MemoryMax  heap   CPUQuota  AllowedCPUs  LimitNOFILE  TasksMax
#   city       sc-ot       1G         cfg    400%      0-3          4096         512
#   emergency  sc-safety   1G         cfg    200%      0-3          1024         256
#   banking    sc-dmz      1G         cfg    400%      4-7          16384        1024
#   crypto     sc-sandbox  256M       128m   50%       8            256          128
#   monitor    sc-mgmt     1G         cfg    100%      9            1024         256
#   probe      sc-safety   512M       256m   100%      0-3          1024         128
#   (cfg = limit.heapMb of the profile file. The legitimate load generator is
#   pinned to CPUs 8-9 by wan-client.sh and the Kali VM to 10-11 by the
#   runbook, so no load or flood generator shares a core with city, emergency
#   or the probe.)
# Baseline profile: no AllowedCPUs, CPUQuota or CPUWeight (defence.cpuPinning
# is false there); MemoryMax, TasksMax and LimitNOFILE stay, they are the
# hard safety caps that keep a baseline run from taking down the host.
#
# reset-bank. A resident starts with 1 000 000 minor units and a 120 s run
# of LoadClient spends about 150 000 per resident, so the accounts last about
# six runs. reset-bank stops banking, deletes its database (run/banking/
# bank.mv.db) and seed-users.txt, starts banking again (it seeds new accounts
# with new passwords) and refreshes the WAN client's copy. The city's audit
# log, replay state and the bank's sequence counters are not touched. Do it
# before each scenario (three runs), in both profiles alike.
#
# The dashboard. The monitor runs headless by default and writes
# run/monitor/metrics.csv once a second (view it with: sudo tail -f
# run/monitor/metrics.csv). To show the Swing dashboard from inside the
# sandbox, on an X11 or XWayland desktop, as the desktop user:
#     xhost +SI:localuser:sc-monitor
#     sudo DISPLAY=$DISPLAY network/sandbox-run.sh monitor hardened --gui
#     xhost -SI:localuser:sc-monitor        (afterwards)
# --gui passes DISPLAY into the unit and binds /tmp/.X11-unix read-only. The
# X socket is a file-system socket, so it is reachable from another network
# namespace; no network path to the desktop is opened.
#
# Environment overrides: JAVA (java binary), SC_SECCOMP=0 (drop the system
# call filter if a JVM build needs a call outside @system-service),
# SC_CPUS_<SERVICE> (e.g. SC_CPUS_BANKING=2-3 on a host with fewer cores).
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

P=$SC_PROJECT
RUN_DIR=$P/run
ALL_DIRS=(banking city crypto emergency monitor officer ca logs)

# ---- arguments ----
ARGS=()
GUI=0
REMOVE_USERS=0
CMD=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --gui) GUI=1; shift ;;
    --remove-users) REMOVE_USERS=1; shift ;;
    -h|--help) usage ;;
    --) shift; CMD=("$@"); break ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
[ ${#ARGS[@]} -ge 1 ] || usage
ACTION=${ARGS[0]}

is_service() { [ -n "${SC_SVC_MAIN[$1]:-}" ]; }
config_for() { if [ "$1" = baseline ]; then echo "config/netns-baseline.properties"; else echo "config/netns.properties"; fi; }
# Value of one key of a profile file.
cfg() { sed -n "s/^$2=//p" "$P/$1" | tail -n 1; }
svc_user() { if [ "$1" = probe ]; then echo sc-probe; else echo "sc-$1"; fi; }
svc_ns() { if [ "$1" = probe ]; then echo sc-safety; else echo "${SC_SVC_NS[$1]}"; fi; }
svc_dir() { if [ "$1" = probe ]; then echo officer; else echo "$1"; fi; }

ensure_user() {
  if id "$1" >/dev/null 2>&1; then
    note "user $1 exists"
  else
    run useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/bin/nologin \
      --comment "SmartCity lab service" "$1"
  fi
}

# Fills the array PROPS with the unit properties of <service> under <profile>.
build_props() {
  local svc=$1 profile=$2 user ns dir mem cpus quota nofile tasks weight other var
  user=$(svc_user "$svc"); ns=$(svc_ns "$svc"); dir=$(svc_dir "$svc")
  case "$svc" in
    city)      mem=1G;   quota=400%; cpus=0-3; nofile=4096;  tasks=512;  weight=500 ;;
    emergency) mem=1G;   quota=200%; cpus=0-3; nofile=1024;  tasks=256;  weight=500 ;;
    banking)   mem=1G;   quota=400%; cpus=4-7; nofile=16384; tasks=1024; weight=100 ;;
    crypto)    mem=256M; quota=50%;  cpus=8;   nofile=256;   tasks=128;  weight=50  ;;
    monitor)   mem=1G;   quota=100%; cpus=9;   nofile=1024;  tasks=256;  weight=100 ;;
    probe)     mem=512M; quota=100%; cpus=0-3; nofile=1024;  tasks=128;  weight=500 ;;
  esac
  var="SC_CPUS_$(tr '[:lower:]' '[:upper:]' <<< "$svc")"
  cpus=${!var:-$cpus}

  PROPS=(
    # Identity: an unprivileged user that owns nothing but its own run directory.
    "User=$user" "Group=$user" "UMask=0077"
    # Network: the zone's namespace; the unit sees only the zone's veth.
    "NetworkNamespacePath=/run/netns/$ns"
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"
    # Privileges: none, and no way to get any.
    "CapabilityBoundingSet=" "AmbientCapabilities=" "NoNewPrivileges=yes"
    "RestrictSUIDSGID=yes" "RestrictNamespaces=yes" "RestrictRealtime=yes" "LockPersonality=yes"
    "SystemCallArchitectures=native"
    # File system: everything read-only, own data directory writable.
    "ProtectSystem=strict" "PrivateTmp=yes" "PrivateDevices=yes"
    "ProtectKernelTunables=yes" "ProtectKernelModules=yes" "ProtectKernelLogs=yes"
    "ProtectControlGroups=yes" "ProtectClock=yes" "ProtectHostname=yes" "ProtectProc=invisible"
    "WorkingDirectory=$P"
    "BindReadOnlyPaths=$P/out $P/lib $P/config $P/run/pub"
    "BindPaths=$P/run/$dir"
    "ReadWritePaths=$P/run/$dir"
    # Resources: hard caps in both profiles.
    "MemoryMax=$mem" "MemorySwapMax=0" "TasksMax=$tasks" "LimitNOFILE=$nofile" "LimitCORE=0"
    "Restart=no" "TimeoutStopSec=10"
  )
  # Home directories vanish (ProtectHome). When the project lives below one,
  # ProtectHome=tmpfs gives an empty /home in which only the bind mounts above
  # appear; "yes" would make the binds impossible. Elsewhere the project
  # directory itself is replaced by an empty tmpfs for the same effect.
  case "$P/" in
    /home/*|/root/*|/run/user/*) PROPS+=("ProtectHome=tmpfs") ;;
    *) PROPS+=("ProtectHome=yes" "TemporaryFileSystem=$P:ro") ;;
  esac
  # Every other run directory is made inaccessible by name as well, so the
  # rule is visible in the unit even where the tmpfs already hides them.
  # "-" = skip silently if the path does not exist in the unit's view.
  for other in "${ALL_DIRS[@]}"; do
    [ "$other" = "$dir" ] || PROPS+=("InaccessiblePaths=-$P/run/$other")
  done
  # Unix sockets cross network namespaces. These three would let a sandboxed
  # process ask the host's resolver or talk on the system bus, i.e. reach
  # outside its zone without a packet passing the router.
  PROPS+=("InaccessiblePaths=-/run/systemd/resolve" "InaccessiblePaths=-/run/nscd" "InaccessiblePaths=-/run/dbus")
  if [ "${SC_SECCOMP:-1}" = 1 ]; then
    # The JIT compiler needs writable-and-executable memory, so
    # MemoryDenyWriteExecute cannot be used with a JVM.
    PROPS+=("SystemCallFilter=@system-service" "SystemCallErrorNumber=EPERM")
  fi
  # CPU isolation is a DoS defence: only where the profile enables it.
  if [ "$(cfg "$(config_for "$profile")" defence.cpuPinning)" = true ]; then
    PROPS+=("AllowedCPUs=$cpus" "CPUQuota=$quota" "CPUWeight=$weight")
  fi
  if [ "$svc" = monitor ] && [ "$GUI" = 1 ]; then
    PROPS+=("BindReadOnlyPaths=/tmp/.X11-unix")
  fi
}

# Fills the array JAVA_CMD with the service's command line.
build_java_cmd() {
  local svc=$1 profile=$2 java heap h2 conf
  conf=$(config_for "$profile")
  java=${JAVA:-$(command -v java || true)}
  [ -n "$java" ] || die "java not found (set JAVA=/path/to/java)"
  h2=$(cd "$P" && find lib -maxdepth 1 -name 'h2-*.jar' 2>/dev/null | sort | head -n 1)
  [ -n "$h2" ] || { [ "$DRY_RUN" = 1 ] && h2=lib/h2.jar; } || die "no lib/h2-*.jar: run ./build.sh as your own user first"
  heap=$(cfg "$conf" limit.heapMb)
  [ "$svc" = crypto ] && heap=128         # must fit the sandbox's MemoryMax=256M
  # SC_JVM_OPTS (lib.sh): IPv4 only, and no DNS look-ups from inside a zone.
  JAVA_CMD=("$java" "-Xmx${heap}m" "${SC_JVM_OPTS[@]}" -cp "out/main:$h2" "${SC_SVC_MAIN[$svc]}" "$conf")
  if [ "$svc" = monitor ] && [ "$GUI" = 0 ]; then JAVA_CMD+=(--headless); fi
}

check_cpus() {
  local cpus=$1 max n
  n=$(nproc --all)
  max=$(tr ',-' '\n' <<< "$cpus" | sort -n | tail -n 1)
  [ "$max" -lt "$n" ] || die "AllowedCPUs=$cpus but this host has CPUs 0-$((n - 1)); set SC_CPUS_<SERVICE> (see the header of $0)"
}

# No service is started on a network whose router has no rule set: without
# the table inet sc_filter (policy drop, flow table) the zones are not
# isolated, and a service must not listen there.
require_router_rules() {
  local policy
  ns_exists "$SC_ROUTER_NS" || die "namespace $SC_ROUTER_NS missing: run network/netns-up.sh first"
  ip netns exec "$SC_ROUTER_NS" nft list table inet sc_filter >/dev/null 2>&1 \
    || die "refusing to start: table inet sc_filter is not loaded in $SC_ROUTER_NS (run network/netns-up.sh)"
  policy=$(ip netns exec "$SC_ROUTER_NS" nft list chain inet sc_filter forward 2>/dev/null | grep -o 'policy [a-z]*' | head -n 1 || true)
  [ "$policy" = "policy drop" ] \
    || die "refusing to start: forward chain of $SC_ROUTER_NS has '${policy:-no policy}', expected 'policy drop'"
}

start_service() {
  local svc=$1 profile=$2 unit=sc-$1 p cpus
  step "start $svc ($profile) in $(svc_ns "$svc") as $(svc_user "$svc")"
  if [ "$DRY_RUN" = 0 ]; then
    require_router_rules
    [ -d "$P/out/main" ] || die "not built: run ./build.sh as your own user first"
    [ -d "$RUN_DIR/ca" ] || die "no keys: run ./run.sh provision as your own user, then $0 prepare"
    id "$(svc_user "$svc")" >/dev/null 2>&1 || die "user $(svc_user "$svc") missing: run $0 prepare"
    [ -e "/run/netns/$(svc_ns "$svc")" ] || die "namespace $(svc_ns "$svc") missing: run network/netns-up.sh"
    if systemctl is-active --quiet "$unit"; then note "$unit is already running"; return 0; fi
    systemctl reset-failed "$unit" 2>/dev/null || true
  fi
  build_props "$svc" "$profile"
  build_java_cmd "$svc" "$profile"
  for p in "${PROPS[@]}"; do
    case "$p" in AllowedCPUs=*) cpus=${p#*=}; [ "$DRY_RUN" = 1 ] || check_cpus "$cpus" ;; esac
  done
  local opts=(--unit="$unit" --description="SmartCity $svc ($profile)" --collect --service-type=exec --quiet)
  if [ "$svc" = monitor ] && [ "$GUI" = 1 ]; then
    [ -n "${DISPLAY:-}" ] || die "--gui needs DISPLAY: sudo DISPLAY=\$DISPLAY $0 monitor $profile --gui"
    opts+=(--setenv="DISPLAY=$DISPLAY")
    note "dashboard on DISPLAY=$DISPLAY; the desktop user must have run: xhost +SI:localuser:sc-monitor"
  fi
  for p in "${PROPS[@]}"; do opts+=(--property="$p"); done
  run systemd-run "${opts[@]}" -- "${JAVA_CMD[@]}"
  if [ "$DRY_RUN" = 0 ]; then
    sleep 1
    if systemctl is-active --quiet "$unit"; then
      note "$unit active, pid $(systemctl show "$unit" -p MainPID --value); log: journalctl -u $unit"
    else
      note "$unit did NOT stay up. Last log lines:"
      journalctl -u "$unit" -n 15 --no-pager | sed 's/^/     /' || true
      return 1
    fi
  fi
}

stop_service() {
  local unit=sc-$1
  if [ "$DRY_RUN" = 1 ] || systemctl is-active --quiet "$unit"; then
    run systemctl stop "$unit"
  else
    note "$unit is not running"
  fi
  [ "$DRY_RUN" = 1 ] || systemctl reset-failed "$unit" 2>/dev/null || true
}

status_service() {
  local unit=sc-$1 pid
  if systemctl is-active --quiet "$unit"; then
    pid=$(systemctl show "$unit" -p MainPID --value)
    printf '%-10s active  pid %-7s user %-12s netns %-10s\n' "$1" "$pid" "$(stat -c %U "/proc/$pid")" "$(ip netns identify "$pid" 2>/dev/null)"
    systemctl show "$unit" -p MemoryCurrent -p MemoryMax -p CPUUsageNSec -p AllowedCPUs -p CPUQuotaPerSecUSec -p TasksCurrent -p TasksMax \
      | tr '\n' ' ' | sed 's/^/           /'; echo
    grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' "/proc/$pid/status" | tr '\n\t' '  ' | sed 's/^/           /'; echo
  else
    printf '%-10s inactive\n' "$1"
  fi
}

# The audit log lives in a directory sc-city can write: never act on a link.
audit_log_is_file() { [ -f "$RUN_DIR/city/audit.log" ] && [ ! -L "$RUN_DIR/city/audit.log" ]; }

audit_sealed() {
  local attrs
  audit_log_is_file || return 1
  attrs=$(lsattr "$RUN_DIR/city/audit.log" 2>/dev/null | awk '{print $1}' || true)
  case "$attrs" in *a*) return 0 ;; *) return 1 ;; esac
}

case "$ACTION" in
  prepare)
    need_root
    need_tools useradd id chown chmod stat lsattr chattr find
    [ "$DRY_RUN" = 1 ] || [ -d "$RUN_DIR/ca" ] || die "no $RUN_DIR/ca: run ./build.sh and ./run.sh provision as your own user first"
    step "1. Service users"
    for svc in "${SC_SERVICES[@]}" probe; do ensure_user "$(svc_user "$svc")"; done
    step "2. Remember who owned run/ (for cleanup)"
    if [ ! -f "$RUN_DIR/.sc-owner" ] && [ "$DRY_RUN" = 0 ]; then
      stat -c '%u:%g' "$RUN_DIR" > "$RUN_DIR/.sc-owner"
      note "owner $(cat "$RUN_DIR/.sc-owner") recorded in run/.sc-owner"
    fi
    step "3. Each run/<service> belongs to sc-<service>, mode 0700; files keep their 0600"
    resealed=0
    if audit_sealed; then run chattr -a "$RUN_DIR/city/audit.log"; resealed=1; fi
    for svc in "${SC_SERVICES[@]}" probe; do
      d=$RUN_DIR/$(svc_dir "$svc"); u=$(svc_user "$svc")
      run mkdir -p "$d"
      # -h: a symbolic link inside is re-owned itself, its target is never touched.
      # (A second "prepare" runs over a tree its service user can write.)
      [ ! -L "$d" ] || die "refusing $d: it is a symbolic link"
      run chown -hR "$u:$u" "$d"
      run chmod 700 "$d"
    done
    [ "$resealed" = 0 ] || run chattr +a "$RUN_DIR/city/audit.log"
    step "4. run/pub (public keys) readable by all; run/ca (offline authority, CA key) root only"
    [ ! -L "$RUN_DIR/pub" ] && [ ! -L "$RUN_DIR/ca" ] || die "refusing: run/pub or run/ca is a symbolic link"
    run chown -hR root:root "$RUN_DIR/pub" "$RUN_DIR/ca"
    run chmod 755 "$RUN_DIR/pub"
    run find "$RUN_DIR/pub" -xdev -type f -exec chmod 644 {} +
    run chmod 700 "$RUN_DIR/ca"
    step "5. The path down to the project must be searchable for the bind mounts' sources (root resolves them; nothing to change)"
    note "prepared. Start with: sudo $0 all [hardened|baseline]"
    note "after the city has started once: sudo $0 seal-audit"
    ;;

  reset-bank)
    need_root; need_tools systemd-run systemctl ip nft
    profile=${ARGS[1]:-hardened}
    check_profile "$profile"
    step "1. Stop banking"
    stop_service banking
    step "2. Delete the bank's database and the demo users' password file (keys, tokens and sequence counters stay)"
    run rm -f "$RUN_DIR/banking/bank.mv.db" "$RUN_DIR/banking/bank.trace.db" "$RUN_DIR/banking/seed-users.txt"
    step "3. Start banking: it creates the schema and seeds res001..res200, mer01..mer05"
    start_service banking "$profile"
    if [ "$DRY_RUN" = 0 ]; then
      for _ in $(seq 60); do [ -s "$RUN_DIR/banking/seed-users.txt" ] && break; sleep 1; done
      [ -s "$RUN_DIR/banking/seed-users.txt" ] || die "banking did not write seed-users.txt within 60 s: sudo $0 logs banking -n 30"
    fi
    step "4. Refresh the WAN client's copy of the users file"
    if [ "$DRY_RUN" = 1 ]; then run "$SC_NET_DIR/wan-client.sh" setup "$profile" --dry-run
    else run "$SC_NET_DIR/wan-client.sh" setup "$profile" >/dev/null && note "evidence/phase6/raw/wan-client/ refreshed"; fi
    ;;

  seal-audit)
    need_root; need_tools chattr lsattr
    [ "$DRY_RUN" = 1 ] || audit_log_is_file || die "no regular file $RUN_DIR/city/audit.log (missing, or a symbolic link): start the city once first"
    # Append-only: even the owner (sc-city) can no longer truncate, overwrite,
    # rename or delete the file; only root can clear the flag. The city opens
    # the log with O_APPEND, so it keeps working.
    run chattr +a "$RUN_DIR/city/audit.log"
    [ "$DRY_RUN" = 1 ] || lsattr "$RUN_DIR/city/audit.log"
    ;;

  unseal-audit)
    need_root; need_tools chattr
    [ "$DRY_RUN" = 1 ] || audit_log_is_file || die "no regular file $RUN_DIR/city/audit.log"
    run chattr -a "$RUN_DIR/city/audit.log"
    ;;

  cleanup)
    need_root; need_tools chown chattr systemctl
    step "1. Stop units"
    for svc in "${SC_SERVICES[@]}"; do stop_service "$svc"; done
    step "2. Clear the append-only flag, give run/ back to its owner"
    if audit_sealed; then run chattr -a "$RUN_DIR/city/audit.log"; fi
    # Owner recorded by prepare; failing that, whoever owns the project directory.
    owner=
    if [ -f "$RUN_DIR/.sc-owner" ] && [ ! -L "$RUN_DIR/.sc-owner" ]; then owner=$(head -n 1 "$RUN_DIR/.sc-owner"); fi
    [[ "$owner" =~ ^[0-9]+:[0-9]+$ ]] || owner=$(stat -c '%u:%g' "$P")
    # -h: links that a service may have left in its directory are re-owned, not followed.
    run chown -hR "$owner" "$RUN_DIR"
    run chmod 755 "$RUN_DIR/pub"
    run rm -f "$RUN_DIR/.sc-owner"
    if [ "$REMOVE_USERS" = 1 ]; then
      step "3. Remove the service users"
      for svc in "${SC_SERVICES[@]}" probe; do
        u=$(svc_user "$svc")
        if id "$u" >/dev/null 2>&1; then run userdel "$u"; fi
      done
    else
      note "service users kept (pass --remove-users to delete them)"
    fi
    ;;

  stop)
    need_root; need_tools systemctl
    target=${ARGS[1]:-all}
    if [ "$target" = all ]; then
      # Reverse start order: clients before the listeners they use.
      for ((i = ${#SC_SERVICES[@]} - 1; i >= 0; i--)); do stop_service "${SC_SERVICES[i]}"; done
    else
      is_service "$target" || usage
      stop_service "$target"
    fi
    ;;

  status)
    need_root; need_tools systemctl ip
    if [ -n "${ARGS[1]:-}" ]; then
      is_service "${ARGS[1]}" || usage
      status_service "${ARGS[1]}"
      systemctl status "sc-${ARGS[1]}" --no-pager -n 5 || true
    else
      for svc in "${SC_SERVICES[@]}"; do status_service "$svc"; done
    fi
    ;;

  logs)
    need_tools journalctl
    if [ -z "${ARGS[1]:-}" ] || ! is_service "${ARGS[1]}"; then usage; fi
    exec journalctl -u "sc-${ARGS[1]}" --no-pager "${ARGS[@]:2}"
    ;;

  exec)
    need_root; need_tools systemd-run
    svc=${ARGS[1]:-}; profile=${ARGS[2]:-hardened}
    { [ "$svc" = probe ] || is_service "$svc"; } || usage
    check_profile "$profile"
    [ ${#CMD[@]} -ge 1 ] || die "exec needs a command after --"
    [ "$DRY_RUN" = 1 ] || require_router_rules
    build_props "$svc" "$profile"
    opts=(--unit="sc-$svc-exec-$$" --description="SmartCity $svc sandbox, one command" --collect --wait --pipe --quiet)
    for p in "${PROPS[@]}"; do opts+=(--property="$p"); done
    # Not echoed when it really runs: the output must be the command's own.
    if [ "$DRY_RUN" = 1 ]; then
      run systemd-run "${opts[@]}" -- "${CMD[@]}"
    else
      systemd-run "${opts[@]}" -- "${CMD[@]}"
    fi
    ;;

  probe)
    # The availability probe of spec 8.1, from the officer station. It logs
    # in as an officer, so it needs an officer's credentials: the first line
    # of run/emergency/seed-officers.txt, which only sc-emergency can read.
    # The line is read with sc-emergency's identity (the file is refused if
    # it, or its directory, is a link, or if anyone else owns it), checked for its shape, written to a root-only
    # file on /run and handed to the unit as a systemd credential
    # (LoadCredential=). The probe reads it from $CREDENTIALS_DIRECTORY, a
    # directory only the unit's user can read. The password is therefore in
    # no command line, no environment and no unit property.
    need_root; need_tools systemd-run
    profile=${ARGS[1]:-hardened}
    check_profile "$profile"
    case " ${CMD[*]:-} " in *" --seconds "*) ;; *) die "probe needs: -- --seconds N [--csv run/officer/DIR]";; esac
    case " ${CMD[*]} " in *" --telemetry "*)
      die "--telemetry cannot be used here: telemetry is read under the monitor identity from the Mgmt zone, and one process cannot be in two zones. The monitor itself probes telemetry at probe.hz; its availability is the column telemetry_avail_pct of run/monitor/metrics.csv." ;;
    esac
    build_props probe "$profile"
    java=${JAVA:-$(command -v java || true)}
    cred=$SC_STATE_DIR/probe-officer.$$
    opts=(--unit="sc-probe-$$" --description="SmartCity availability probe ($profile)" --collect --wait --pipe --quiet
          --property="LoadCredential=officer:$cred")
    for p in "${PROPS[@]}"; do opts+=(--property="$p"); done
    # The small shell only points the probe at the credential and is replaced by the JVM.
    # shellcheck disable=SC2016   # expanded by that shell inside the unit, not here
    cmd=(/bin/sh -c 'PROBE_OFFICER_FILE="$CREDENTIALS_DIRECTORY/officer" exec "$@"' sh
         "$java" -Xmx256m "${SC_JVM_OPTS[@]}" -cp "out/main:$(cd "$P" && find lib -maxdepth 1 -name 'h2-*.jar' | sort | head -n 1)"
         tr.smartcity.tools.AvailabilityProbe --config "$(config_for "$profile")" "${CMD[@]}")
    if [ "$DRY_RUN" = 1 ]; then
      note "the first line of run/emergency/seed-officers.txt goes, checked, into the root-only file $cred"
      run systemd-run "${opts[@]}" -- "${cmd[@]}"
    else
      need_tools setpriv stat
      require_router_rules
      seed=$RUN_DIR/emergency/seed-officers.txt
      [ -e "$seed" ] || [ -L "$seed" ] || die "no $seed: start the emergency service once (it writes the file at its first start)"
      line=$(credential_lines sc-emergency "$seed" | head -n 1) || exit 1
      [[ "$line" =~ $SC_CRED_LINE ]] || die "$seed: no usable 'user password' line"
      [ -d "$SC_STATE_DIR" ] && [ ! -L "$SC_STATE_DIR" ] || die "$SC_STATE_DIR missing: run network/netns-up.sh"
      trap 'rm -f "$cred"' EXIT
      ( umask 077; printf '%s\n' "$line" > "$cred" )
      unset line
      systemd-run "${opts[@]}" -- "${cmd[@]}"
    fi
    ;;

  unit-file)
    svc=${ARGS[1]:-}; profile=${ARGS[2]:-hardened}
    { [ "$svc" = probe ] || is_service "$svc"; } || usage
    check_profile "$profile"
    build_props "$svc" "$profile"
    echo "# Equivalent of: $0 $svc $profile   (generated; the unit itself is transient)"
    echo "[Unit]"
    echo "Description=SmartCity $svc ($profile)"
    echo
    echo "[Service]"
    echo "Type=exec"
    if [ "$svc" = probe ]; then
      echo "ExecStart=/usr/bin/true"
    else
      build_java_cmd "$svc" "$profile"
      echo "ExecStart=${JAVA_CMD[*]}"
    fi
    printf '%s\n' "${PROPS[@]}"
    ;;

  all)
    need_root; need_tools systemd-run systemctl ip nft
    profile=${ARGS[1]:-hardened}
    check_profile "$profile"
    [ "$DRY_RUN" = 1 ] || require_router_rules
    for svc in "${SC_SERVICES[@]}"; do
      start_service "$svc" "$profile"
    done
    [ "$DRY_RUN" = 1 ] || { echo; for svc in "${SC_SERVICES[@]}"; do status_service "$svc"; done; }
    ;;

  *)
    is_service "$ACTION" || usage
    need_root; need_tools systemd-run systemctl ip
    profile=${ARGS[1]:-hardened}
    check_profile "$profile"
    start_service "$ACTION" "$profile"
    ;;
esac
