#!/usr/bin/env bash
# Fails if the four profile files do not define exactly the same keys, or if
# a netns file differs from its dev counterpart in anything but addresses.
#
#   scripts/check-config-keys.sh
#
# config/hardened.properties and config/baseline.properties are the dev
# profile (loopback addresses); config/netns.properties and
# config/netns-baseline.properties are the same settings with the addresses
# of the namespace lab. A key added to one file and forgotten in another
# makes a service fail at start ("missing config key") in that profile only,
# so this check is run after every change of a profile file.
set -euo pipefail
cd "$(dirname "$0")/.."

FILES=(config/hardened.properties config/baseline.properties config/netns.properties config/netns-baseline.properties)
for t in sed sort uniq diff grep; do command -v "$t" >/dev/null || { echo "ERROR: required tool not found: $t" >&2; exit 1; }; done

keys() { grep -vE '^[[:space:]]*(#|$)' "$1" | sed 's/[[:space:]]*=.*//' | sort; }

rc=0
for f in "${FILES[@]}"; do
  [ -f "$f" ] || { echo "FAIL  $f is missing"; rc=1; continue; }
  dup=$(keys "$f" | uniq -d | tr '\n' ' ')
  if [ -n "$dup" ]; then echo "FAIL  $f defines a key twice: $dup"; rc=1; fi
done
[ "$rc" = 0 ] || exit 1

ref=${FILES[0]}
for f in "${FILES[@]:1}"; do
  if d=$(diff <(keys "$ref") <(keys "$f")); then
    echo "ok    $f has the same $(keys "$f" | wc -l) keys as $ref"
  else
    echo "FAIL  key sets differ: $ref (<) and $f (>)"
    printf '%s\n' "$d" | grep '^[<>]' | sed 's/^/        /'
    rc=1
  fi
done

# A netns file may differ from its dev file only in address-valued keys.
ADDRESS_KEYS='^(banking|crypto|city|emergency|monitor|probe)\.host=|\.allowedPeers=|^banking\.allowedOrigins='
for pair in "hardened:netns" "baseline:netns-baseline"; do
  dev=config/${pair%%:*}.properties; ns=config/${pair##*:}.properties
  if d=$(diff <(grep -vE '^[[:space:]]*(#|$)' "$dev" | grep -vE "$ADDRESS_KEYS" | sort) \
              <(grep -vE '^[[:space:]]*(#|$)' "$ns" | grep -vE "$ADDRESS_KEYS" | sort)); then
    echo "ok    $ns equals $dev apart from addresses"
  else
    echo "FAIL  $ns differs from $dev in a value that is not an address:"
    printf '%s\n' "$d" | grep '^[<>]' | sed 's/^/        /'
    rc=1
  fi
  loop=$(grep -n '127\.' "$ns" | grep -v '^[0-9]*:[[:space:]]*#' || true)
  if [ -n "$loop" ]; then
    echo "FAIL  $ns still contains a loopback address:"; printf '%s\n' "$loop" | sed 's/^/        /'; rc=1
  fi
done
exit "$rc"
