# Shared constants and helpers of the network scripts. Sourced, not executed.
# shellcheck shell=bash disable=SC2034   # the variables are used by the scripts that source this file
#
# Address plan (spec 5.1 and 5.2, netns profile):
#   zone      namespace    subnet          router if    router  service
#   WAN       (host)       10.50.0.0/24    rt-wan       .1      host .254, Kali .50
#   DMZ       sc-dmz       10.50.10.0/24   rt-dmz       .1      banking   .2
#   Safety    sc-safety    10.50.20.0/24   rt-safety    .1      emergency .2, officer/probe .9
#   Sandbox   sc-sandbox   10.50.30.0/24   rt-sandbox   .1      crypto    .2
#   OT        sc-ot        10.50.40.0/24   rt-ot        .1      city      .2
#   Mgmt      sc-mgmt      10.50.50.0/24   rt-mgmt      .1      monitor   .2
#   (clients) sc-res       on the WAN bridge            -       .100, residents .151-.250

SC_NET_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SC_PROJECT=$(dirname "$SC_NET_DIR")
export SC_NET_DIR SC_PROJECT

SC_PREFIX=10.50                 # every address of the lab is inside 10.50.0.0/16
SC_ROUTER_NS=sc-router
SC_ZONES=(dmz safety sandbox ot mgmt)
declare -A SC_ZONE_NS=([dmz]=sc-dmz [safety]=sc-safety [sandbox]=sc-sandbox [ot]=sc-ot [mgmt]=sc-mgmt)
declare -A SC_ZONE_NET=([dmz]=10 [safety]=20 [sandbox]=30 [ot]=40 [mgmt]=50)
SC_ALL_NS=("$SC_ROUTER_NS" sc-dmz sc-safety sc-sandbox sc-ot sc-mgmt)

SC_WAN_BR=sc-wan                # host bridge the Kali VM NIC joins
SC_WAN_HOST_IF=sc-wan-rt        # host end of the veth to the router (a port of sc-wan)
SC_WAN_RT_IF=rt-wan             # router end
SC_WAN_ROUTER_IP=$SC_PREFIX.0.1
SC_WAN_HOST_IP=$SC_PREFIX.0.254
SC_KALI_IP=$SC_PREFIX.0.50
SC_PROBE_IP=$SC_PREFIX.20.9     # officer / probe station, second address in sc-safety
SC_BANKING_IP=$SC_PREFIX.10.2

# Resident clients: a namespace on the WAN bridge from which tools/LoadClient
# runs with one WAN address per simulated resident (nftables-resident-nat.nft).
SC_RES_NS=sc-res
SC_RES_HOST_IF=sc-wan-res       # host end of its veth (a port of sc-wan)
SC_RES_IP=$SC_PREFIX.0.100      # its own address; residents .151-.200, LoadClient flood .201-.250

# Where the WAN-side tools find their files: copies of public material only
# (CA certificate, public keys) and the demo users' passwords. Made by
# "wan-client.sh setup"; git-ignored.
SC_CLIENT_DIR=$SC_PROJECT/evidence/phase6/raw/wan-client

# JVM options of everything that runs inside a namespace.
# preferIPv4Stack: IPv6 is off in the lab.
# jdk.net.hosts.file=/dev/null: the JVM resolves names from this (empty) file
#   only and never asks DNS. The JDK's HTTPS server looks up the name of every
#   client address; inside a zone namespace the host's resolver is unreachable,
#   so each new connection would wait for the resolver's time-out (longer than
#   banking.headerTimeoutMs, so the request fails). All addresses in the
#   profile files are literals. It also closes DNS as a way out of a zone.
SC_JVM_OPTS=(-Djava.net.preferIPv4Stack=true -Djdk.net.hosts.file=/dev/null)

SC_STATE_DIR=/run/sc-netns      # markers of what netns-up.sh created (tmpfs, gone after a reboot like the namespaces)

# Services, their namespaces and main classes (same classes as run.sh).
SC_SERVICES=(monitor city crypto emergency banking)    # start order: listeners before their clients
declare -A SC_SVC_NS=([banking]=sc-dmz [crypto]=sc-sandbox [city]=sc-ot [emergency]=sc-safety [monitor]=sc-mgmt)
declare -A SC_SVC_MAIN=(
  [monitor]=tr.smartcity.monitoring.MonitorMain
  [city]=tr.smartcity.city.CityMain
  [crypto]=tr.smartcity.crypto.CryptoMain
  [emergency]=tr.smartcity.emergency.EmergencyMain
  [banking]=tr.smartcity.banking.BankingMain
)

DRY_RUN=${DRY_RUN:-0}

die() { echo "ERROR: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

# Prints the command, then runs it unless DRY_RUN=1.
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  if [ "$DRY_RUN" = 0 ]; then "$@"; fi
}

# Like run, but a failure is reported and tolerated.
try() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  if [ "$DRY_RUN" = 0 ]; then "$@" || note "(ignored: exit status $?)"; fi
}

# Runs a command inside a namespace.
nsx() { local ns=$1; shift; run ip netns exec "$ns" "$@"; }

need_root() {
  [ "$DRY_RUN" = 1 ] && return 0
  [ "$(id -u)" = 0 ] || die "this script must run as root (sudo $0 ...), or with --dry-run to only print the commands"
}

need_tools() {
  local t missing=()
  for t in "$@"; do command -v "$t" >/dev/null || missing+=("$t"); done
  [ ${#missing[@]} -eq 0 ] && return 0
  if [ "$DRY_RUN" = 1 ]; then
    note "(dry run: tool(s) not installed here: ${missing[*]})"
  else
    die "required tool(s) not found: ${missing[*]}"
  fi
}

# ---- Files that a service user can write --------------------------------
# After "sandbox-run.sh prepare" every run/<service> directory belongs to an
# unprivileged service user. A root script that needs a file from there must
# assume that the service arranged what it finds: a symbolic link (the file,
# or a directory on the way) to something only root may read, a file owned
# by somebody else, or content chosen by the service. Therefore:
#   (1) the file's directory must be a real directory whose resolved path is
#       exactly the expected one below the project (no link on the way);
#   (2) the file must be a regular file, not a link, owned by the ONE
#       identity that is expected to write it (named by the caller, never
#       taken from the file); a file of root or of anyone else is refused;
#   (3) it is opened with that identity, never as root, so that even a path
#       swapped after the checks yields nothing that identity could not read;
#   (4) its content is parsed strictly and never evaluated by a shell.
# No root process (and no Java program run as root) opens such a path.

# cat_as <identity> <file below run/>: prints the file, read as <identity>.
# <identity> is a service user name (sc-banking ...) or "root" for the
# directories only root writes after prepare (run/pub, run/ca).
# Before "prepare" (dev profile, rootless rehearsal) the whole of run/ still
# belongs to the user who provisioned it; then that user is the identity,
# provided the directory itself is theirs as well.
cat_as() {
  local who=$1 f=$2 dir want real uid gid owner dir_owner run_uid
  case "$f" in "$SC_PROJECT"/run/*) ;; *) die "cat_as: $f is not below $SC_PROJECT/run";; esac
  dir=$(dirname -- "$f")
  [ -d "$dir" ] && [ ! -L "$dir" ] || die "refusing $f: its directory is missing or is a symbolic link"
  want=$(realpath -e -- "$SC_PROJECT")${dir#"$SC_PROJECT"}
  real=$(realpath -e -- "$dir")
  [ "$real" = "$want" ] || die "refusing $f: its directory resolves to $real, expected $want"
  [ ! -L "$f" ] || die "refusing $f: it is a symbolic link"
  [ -f "$f" ] || die "refusing $f: not a regular file"
  run_uid=$(stat -c %u -- "$SC_PROJECT/run")
  if [ "$who" = root ]; then uid=0
  elif uid=$(id -u "$who" 2>/dev/null); then :
  else uid=$run_uid          # the service users do not exist yet: nothing is prepared
  fi
  owner=$(stat -c %u -- "$f"); dir_owner=$(stat -c %u -- "$dir")
  if [ "$owner" != "$uid" ] || [ "$dir_owner" != "$uid" ]; then
    if [ "$owner" = "$run_uid" ] && [ "$dir_owner" = "$run_uid" ]; then
      uid=$run_uid           # unprepared tree, owned throughout by the provisioning user
    else
      die "refusing $f: file owned by uid $owner in a directory of uid $dir_owner, expected $who (uid $uid) for both"
    fi
  fi
  if [ "$uid" = "$(id -u)" ]; then
    cat -- "$f"
  else
    gid=$(id -g "$uid" 2>/dev/null) || die "no group for uid $uid"
    setpriv --reuid="$uid" --regid="$gid" --clear-groups --inh-caps=-all --bounding-set=-all -- cat -- "$f"
  fi
}

# The only shape a line of seed-users.txt or seed-officers.txt may have:
# a lower-case name, one space, a password of letters, digits, _ and -.
SC_CRED_LINE='^[a-z0-9]+ [A-Za-z0-9_-]+$'

# credential_lines <identity> <file>: prints the file if EVERY line has that shape, dies otherwise.
credential_lines() {
  local text bad
  text=$(cat_as "$1" "$2") || exit 1
  [ -n "$text" ] || die "$2 is empty"
  bad=$(grep -cvE "$SC_CRED_LINE" <<< "$text" || true)
  [ "$bad" = 0 ] || die "$2 has $bad line(s) that are not 'name password' in the expected alphabet: refusing to use it"
  printf '%s\n' "$text"
}

# Runs a command as the user who called sudo (as the current user when there is none).
as_caller() {
  if [ -n "${SUDO_UID:-}" ] && [ "$(id -u)" = 0 ]; then
    setpriv --reuid="$SUDO_UID" --regid="${SUDO_GID:-$SUDO_UID}" --init-groups --inh-caps=-all --bounding-set=-all -- "$@"
  else
    "$@"
  fi
}

ns_exists() { ip netns list 2>/dev/null | awk -v n="$1" '$1 == n {found = 1} END {exit !found}'; }

check_profile() {
  case "$1" in hardened|baseline) ;; *) die "unknown profile '$1' (hardened or baseline)";; esac
}
