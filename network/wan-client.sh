#!/usr/bin/env bash
# The legitimate clients on the WAN side: gives tools/LoadClient, the outside
# cases of tools/AttackClient and curl what they need to talk to banking:8443
# through the router, like a resident would.
#
#   sudo network/wan-client.sh setup [hardened|baseline]
#   sudo network/wan-client.sh load [LoadClient options...]
#        network/wan-client.sh login [username]     prints a session token
#   Add --dry-run to print what would be run.
#
# setup  Makes evidence/phase6/raw/wan-client/ (git-ignored), holding only
#        what a client may have:
#          ca.pem                       the project CA certificate (public)
#          banking/trust.p12, tls.pass  a NEW trust store with that certificate
#                                       and its own password (not banking's)
#          banking/seed-users.txt       the demo users' passwords (a copy)
#          pub/                         the public keys (receipts are verified)
#          client.properties            the netns profile with runDir = this
#                                       directory; for AttackClient and curl
#          loadclient.properties        the same with banking.host=127.0.10.1,
#                                       for LoadClient inside sc-res
#        The tools look for <runDir>/banking/... because that is where the
#        dev profile keeps a copy of the public CA store; no private key of
#        the bank is copied. Run setup again after switching profile.
#        How it handles files (it runs as root next to directories that
#        service users can write): the CA certificate comes from run/ca and
#        the public keys from run/pub, which no service can write; the users
#        file, which sc-banking writes, is refused if it is a symbolic link,
#        is read with sc-banking's identity, and is copied only if every line
#        is "name password" in the expected alphabet; every file of the client
#        directory is created with the identity of the user who called sudo,
#        so root never writes into, or changes the owner of, a tree somebody
#        else controls.
# load   Runs tools.LoadClient inside the namespace sc-res as the user who
#        called sudo, pinned to CPUs 8-9 (SC_LOAD_CPUS). LoadClient binds one
#        loopback address per resident (127.0.98.N) and dials the bank's dev
#        address; nftables-resident-nat.nft turns these into the WAN addresses
#        10.50.0.(150+N) and 10.50.10.2, so the router and the bank see 50
#        separate residents. Example:
#          sudo network/wan-client.sh load --rate 200 --users 50 --seconds 120 \
#               --warmup 20 --seed 1 --out evidence/phase6/raw/RUN-load.csv \
#               --summary evidence/phase6/raw/RUN-load.txt
#        LoadClient's own --flood N comes from 10.50.0.201.. in the same way;
#        the runbook uses Kali for floods and this only as a cross-check.
# login  Logs a demo user in (default: the first of the copied users file)
#        and prints the bearer token, for manual curl requests:
#          TOKEN=$(network/wan-client.sh login)
#        The users file is data, not shell: its line is checked against the
#        expected shape and sent to curl on standard input; nothing from it
#        is evaluated, and the password is not put on a command line.
set -euo pipefail
# shellcheck source=network/lib.sh
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

ARGS=()
for a in "$@"; do
  if [ "$a" = --dry-run ] && [ ${#ARGS[@]} -le 1 ]; then DRY_RUN=1; else ARGS+=("$a"); fi
done
[ ${#ARGS[@]} -ge 1 ] || usage
ACTION=${ARGS[0]}
D=$SC_CLIENT_DIR
P=$SC_PROJECT
H2=$(cd "$P" && find lib -maxdepth 1 -name 'h2-*.jar' 2>/dev/null | sort | head -n 1)

# Writes standard input to a new file of the client directory, as the caller.
write_as_caller() { # write_as_caller <mode> <file>
  as_caller sh -c 'umask 077; cat > "$2" && chmod "$1" "$2"' sh "$1" "$2"
}

case "$ACTION" in
  setup)
    profile=${ARGS[1]:-hardened}
    check_profile "$profile"
    need_root
    need_tools keytool sed base64 head find
    if [ "$profile" = baseline ]; then conf=$P/config/netns-baseline.properties; else conf=$P/config/netns.properties; fi
    [ "$DRY_RUN" = 1 ] || [ -f "$P/run/banking/trust.p12" ] || die "no $P/run/banking/trust.p12: run ./run.sh provision first"
    need_tools setpriv stat
    CA_DIR=$P/run/ca
    if [ "$DRY_RUN" = 0 ]; then
      [ -f "$CA_DIR/ca.p12" ] && [ ! -L "$CA_DIR/ca.p12" ] && [ ! -L "$CA_DIR/ca.pass" ] \
        || die "no CA store in $CA_DIR: run ./run.sh provision first"
      # Nothing below may be reachable through a link planted in the client directory.
      links=$(find "$D" -type l 2>/dev/null | head -n 3 || true)
      [ -z "$links" ] || die "symbolic link(s) inside $D: $links - remove the directory and run setup again"
    fi
    step "client directory $D (every file is written as $(id -un "${SUDO_UID:-$(id -u)}" 2>/dev/null || echo you))"
    run as_caller mkdir -p "$D/banking" "$D/pub"
    run as_caller rm -f "$D/ca.pem" "$D/banking/trust.p12" "$D/banking/tls.pass" "$D/banking/seed-users.txt"
    printf '+ keytool -exportcert -rfc -alias ca -keystore run/ca/ca.p12 ...  >  %s (as the caller)\n' "$D/ca.pem"
    if [ "$DRY_RUN" = 0 ]; then
      # run/ca is written by Provision only and belongs to root after prepare (before
      # that, to the user who provisioned): cat_as refuses anything else, so keytool,
      # the one tool run as root here, is given no path a service could have arranged.
      cat_as root "$CA_DIR/ca.p12" >/dev/null && cat_as root "$CA_DIR/ca.pass" >/dev/null || exit 1
      keytool -exportcert -rfc -alias ca -keystore "$CA_DIR/ca.p12" -storetype PKCS12 \
        -storepass:file "$CA_DIR/ca.pass" | write_as_caller 644 "$D/ca.pem"
      grep -q 'BEGIN CERTIFICATE' "$D/ca.pem" || die "could not export the CA certificate from $CA_DIR/ca.p12"
      head -c 18 /dev/urandom | base64 | tr -d '\n' | write_as_caller 600 "$D/banking/tls.pass"
    fi
    run as_caller keytool -importcert -noprompt -alias ca -file "$D/ca.pem" -keystore "$D/banking/trust.p12" \
      -storetype PKCS12 -storepass:file "$D/banking/tls.pass"
    printf '+ copy run/pub/*.pub (regular files only) -> %s (as the caller)\n' "$D/pub/"
    if [ "$DRY_RUN" = 0 ]; then
      for f in "$P"/run/pub/*.pub; do
        case "$(basename "$f")" in *[!A-Za-z0-9._-]*) die "unexpected file name in run/pub: $f";; esac
        cat_as root "$f" | write_as_caller 644 "$D/pub/$(basename "$f")"
      done
    fi
    SEED=$P/run/banking/seed-users.txt
    printf '+ copy %s, read as its owner and checked line by line -> %s (as the caller)\n' "$SEED" "$D/banking/seed-users.txt"
    if [ "$DRY_RUN" = 0 ]; then
      if [ -e "$SEED" ] || [ -L "$SEED" ]; then
        credential_lines sc-banking "$SEED" | write_as_caller 600 "$D/banking/seed-users.txt"
        [ -s "$D/banking/seed-users.txt" ] || die "the users file was refused (see the message above)"
      else
        note "no run/banking/seed-users.txt yet: start banking once, then run setup again"
      fi
    fi
    printf '+ write %s and %s from %s (as the caller)\n' "$D/client.properties" "$D/loadclient.properties" "$conf"
    if [ "$DRY_RUN" = 0 ]; then
      { echo "# Generated by network/wan-client.sh setup from $(basename "$conf"): a WAN client's view."
        sed -e '/^#/d' -e "s|^runDir=.*|runDir=$D|" "$conf"; } | write_as_caller 644 "$D/client.properties"
      { echo "# Generated by network/wan-client.sh setup: as client.properties, but the bank is dialled at its"
        echo "# dev address, which nftables-resident-nat.nft in sc-res translates to 10.50.10.2."
        sed -e '/^#/d' -e "s|^runDir=.*|runDir=$D|" -e 's|^banking\.host=.*|banking.host=127.0.10.1|' "$conf"; } \
        | write_as_caller 644 "$D/loadclient.properties"
    fi
    note "done. A session token for manual requests: TOKEN=\$(network/wan-client.sh login)"
    ;;

  load)
    need_root
    need_tools ip java setpriv taskset
    [ "$DRY_RUN" = 1 ] || [ -f "$D/loadclient.properties" ] || die "no $D/loadclient.properties: run $0 setup first"
    [ "$DRY_RUN" = 1 ] || ns_exists "$SC_RES_NS" || die "namespace $SC_RES_NS missing: run network/netns-up.sh"
    cpus=${SC_LOAD_CPUS:-8,9}
    pin=(taskset -c "$cpus")
    if [ "$cpus" = none ]; then pin=(); fi
    cmd=(ip netns exec "$SC_RES_NS")
    if [ -n "${SUDO_UID:-}" ]; then
      cmd+=(setpriv --reuid="$SUDO_UID" --regid="${SUDO_GID:-$SUDO_UID}" --init-groups --inh-caps=-all --bounding-set=-all --)
    fi
    cmd+=("${pin[@]}" java -Xmx512m "${SC_JVM_OPTS[@]}" -cp "$P/out/main:$P/$H2" tr.smartcity.tools.LoadClient
          --config "$D/loadclient.properties" "${ARGS[@]:1}")
    cd "$P"
    run "${cmd[@]}"
    ;;

  login)
    need_tools curl grep sed
    F=$D/banking/seed-users.txt
    [ ! -L "$F" ] && [ -f "$F" ] || die "no $F: run sudo $0 setup first"
    want=${ARGS[1]:-}
    case "$want" in *[!a-z0-9]*) die "user name may contain lower-case letters and digits only";; esac
    if [ -n "$want" ]; then line=$(grep -m 1 -E "^$want " "$F" || true); else line=$(head -n 1 "$F"); fi
    [[ "$line" =~ $SC_CRED_LINE ]] || die "no usable 'name password' line for '${want:-the first user}' in $F"
    u=${line%% *}; pw=${line#* }
    if [ "$DRY_RUN" = 1 ]; then
      echo "+ printf '{\"user\":\"$u\",\"password\":\"...\"}' | curl -s --cacert $D/ca.pem -X POST https://$SC_BANKING_IP:8443/api/login -H 'Content-Type: application/json' --data @-"
      exit 0
    fi
    # Both values passed the shape check above, so they need no JSON escaping.
    reply=$(printf '{"user":"%s","password":"%s"}' "$u" "$pw" \
      | curl -s -m 15 --cacert "$D/ca.pem" -X POST "https://$SC_BANKING_IP:8443/api/login" \
             -H 'Content-Type: application/json' --data @-) || die "login request failed (is banking up? is the lab up?)"
    token=$(sed -n 's/.*"token":"\([A-Za-z0-9_-]*\)".*/\1/p' <<< "$reply")
    [ -n "$token" ] || die "no token in the answer: $reply"
    printf '%s\n' "$token"
    ;;

  *) usage ;;
esac
