"""Locust load definitions for the public API of DigiBank (banking:8443).

Two user classes, each runnable alone (by class name or by tag):

  LegitResident  tag "legit"   A seeded resident: logs in once, then pays
                               (EV charging mostly) at a steady, modest rate
                               on a kept-alive connection. This is the
                               legitimate workload whose latency, error rate
                               and rejection rate the report gives.
  FloodUser      tag "flood"   The application-layer attacker: unauthenticated
                               requests to /api/login and /api/pay as fast as
                               the connection allows. Run from the Kali VM.

Set-up (once, on the host and on Kali; Locust is not part of the project):
  python3 -m venv ~/locust-venv && ~/locust-venv/bin/pip install locust
  (Kali alternative: sudo apt install python3-locust)

TLS. The server certificate is signed by the project CA made by Provision and
carries 10.50.10.2 as subject alternative name. "sudo network/wan-client.sh
setup" exports the CA certificate to evidence/phase6/raw/wan-client/ca.pem
(it runs: keytool -exportcert -rfc -alias ca -keystore run/banking/trust.p12
-storetype PKCS12 -storepass:file run/banking/tls.pass -file ca.pem) and
copies the users file next to it. Pass SC_CA=<that ca.pem>. Without SC_CA the
certificate is not verified (verify=False), which is acceptable for a load
generator on an isolated bridge and must not be copied into a real client.

API contract used here (banking/ApiHandlers.java):
  POST /api/login {user, password}            200 {token, expiresInSec}
  POST /api/pay   {service, target, amount, method [, txRef]}
                  header Authorization: Bearer <token>, optional Idempotency-Key
                  200 {paymentId, state: COMMITTED, receipt, refund}
                  202 same shape, outcome pending (the bank reconciles later)
                  409 same shape + error, state RELEASED (e.g. rejected_by_city,
                      tx_ref_reused)
                  401 session ended, 429 rate limited, 503 overloaded
  A CRYPTO payment must carry txRef ([A-Za-z0-9]{8,64}), each one only once.
  The utility flow pays on the resident's own meter (meter-NNN of resNNN).

Environment:
  SC_USERS       file of "username password" lines: the copy of
                 run/banking/seed-users.txt that "wan-client.sh setup" puts in
                 evidence/phase6/raw/wan-client/banking/. Required by
                 LegitResident. Only res001..res100 are used (they own a meter).
  SC_CA          CA certificate (PEM) to verify the server with. Default: no verification.
  SC_USER_RPS    requests per second per resident (default 4: 50 residents
                 give the 200 requests/s of spec 8.1).
  SC_MIX         weights "ev=70,transit=15,utility=10,crypto=5" (default, as LoadClient).
  SC_AMOUNT      amount per payment in minor units (default 100; utility pays 10).
  SC_SOURCES     first-last host numbers on 10.50.0.0/24, e.g. "101-150": each
                 resident binds its own source address (netns-up.sh --residents
                 adds them to the host). The per-source limits of the router
                 and of the token bucket are then met as by separate residents.
                 Without it all residents share the host's address and are
                 limited as ONE source; say so in the report if you do that.
  SC_FLOOD_USERNAMES  "random" (default): logins for names that do not exist.
                 "seeded": logins for res001..res200 with wrong passwords,
                 which exercises the lock-out (5 failures lock an account for
                 60 s) and so denies service to real residents who log in
                 during the flood. Use it only for the run that shows this.

Command lines (run each condition three times; --csv writes the numbers):

  Legitimate load alone, on the host (normal scenario, both profiles):
    W=evidence/phase6/raw/wan-client
    SC_USERS=$W/banking/seed-users.txt SC_CA=$W/ca.pem SC_SOURCES=101-150 \
    locust -f network/locustfile.py LegitResident --headless -u 50 -r 50 \
        -H https://10.50.10.2:8443 -t 140s --csv evidence/phase6/raw/legit-<profile>-<n> --only-summary
    (-t 140s = 20 s warm-up + 120 s measured; the per-request file of
     --csv-full-history lets you discard the first 20 s exactly.)

  HTTP flood, on Kali, started 20 s after the legitimate load:
    locust -f locustfile.py FloodUser --headless -u 400 -r 200 \
        -H https://10.50.10.2:8443 -t 120s --csv flood-<profile>-<n> --only-summary

  Selecting what runs: always name the class (LegitResident or FloodUser) as
  shown above. The tags "legit" and "flood" mark the tasks of each class and
  may be added after the class name ("... FloodUser --tags flood ..."). Tags
  alone do not select a class: Locust then creates both classes and stops,
  because one of them has no task left.

Numbers to record per run (results table of docs/report/09-network-verification.md):
  from legit-*_stats.csv, row "Aggregated" and row "/api/pay EV_CHARGE":
      Request Count, Failure Count, Requests/s, 50%, 95%, 99%
  offered rate          = users x SC_USER_RPS (constant_throughput keeps it
                          unless the server is slower than the pacing)
  successful throughput = (Request Count - Failure Count) / measured seconds
  error rate            = Failure Count / Request Count
  legitimate rejections = the "rejected 429" and "rejected 503" counts printed
                          at the end of the run, divided by Request Count
  pending               = the 202 count: accepted, outcome not yet known; they
                          are reported apart, neither success nor rejection
  from flood-*_stats.csv: Requests/s (the offered flood rate) and the status
                          code table printed at the end.
Locust is closed-loop (a slow server lowers the offered rate); LoadClient is
open-loop and counts a payment as successful only if its receipt verifies
under the city's key. The latency claim of criterion 1 is taken from
LoadClient (sudo network/wan-client.sh load ...); Locust is the tool the
brief names and gives the second, independent measurement.
"""

import os
import random
import threading
import uuid
from collections import Counter

from locust import HttpUser, FastHttpUser, constant, constant_throughput, events, tag, task
from locust.exception import StopUser
from requests.adapters import HTTPAdapter

# ---------------------------------------------------------------- settings

USER_RPS = float(os.environ.get("SC_USER_RPS", "4"))
AMOUNT = int(os.environ.get("SC_AMOUNT", "100"))
CA_FILE = os.environ.get("SC_CA") or None
FLOOD_USERNAMES = os.environ.get("SC_FLOOD_USERNAMES", "random")


def _parse_mix(text):
    """'ev=70,transit=15' -> {'ev': 70, 'transit': 15}; unknown names are an error."""
    mix = {}
    for part in text.split(","):
        name, _, weight = part.partition("=")
        name = name.strip()
        if name not in ("ev", "transit", "utility", "crypto"):
            raise ValueError("SC_MIX: unknown flow '%s'" % name)
        mix[name] = int(weight)
    return mix


MIX = _parse_mix(os.environ.get("SC_MIX", "ev=70,transit=15,utility=10,crypto=5"))

# Request bodies per flow, as tools/LoadClient builds them. Targets are the
# devices seeded in the CityController; "meter" is the resident's own number.
def _body(flow, meter):
    if flow == "transit":
        body = {"service": "TRANSIT_PASS", "target": "gate-%02d" % random.randint(1, 10)}
    elif flow == "utility":
        body = {"service": "UTILITY", "target": "meter-%03d" % meter}
    else:
        body = {"service": "EV_CHARGE", "target": "charger-%02d" % random.randint(1, 20)}
    body["amount"] = 10 if flow == "utility" else AMOUNT
    body["method"] = "CRYPTO" if flow == "crypto" else "FIAT"
    if flow == "crypto":
        body["txRef"] = "LO" + uuid.uuid4().hex          # one transfer reference pays once
    return body


def _load_credentials():
    """Reads 'username password' lines; residents only (res...), in file order."""
    path = os.environ.get("SC_USERS")
    if not path:
        return []
    creds = []
    with open(path, encoding="ascii") as f:
        for line in f:
            parts = line.split()
            # res001..res100 own a meter, which the utility flow needs.
            if len(parts) == 2 and parts[0].startswith("res") and parts[0][3:].isdigit() and int(parts[0][3:]) <= 100:
                creds.append((parts[0], parts[1]))
    return creds


def _source_addresses():
    """SC_SOURCES='101-150' -> ['10.50.0.101', ..., '10.50.0.150']."""
    text = os.environ.get("SC_SOURCES")
    if not text:
        return []
    first, _, last = text.partition("-")
    return ["10.50.0.%d" % n for n in range(int(first), int(last or first) + 1)]


_CREDENTIALS = _load_credentials()
_SOURCES = _source_addresses()
_next_user = 0
_next_lock = threading.Lock()
_warned = False

# Status codes seen, per user class; printed when the run ends.
STATUS = {"legit": Counter(), "flood": Counter()}


class SourceAddressAdapter(HTTPAdapter):
    """Makes every connection of one session leave from a fixed local address."""

    def __init__(self, source_ip, **kwargs):
        self._source = (source_ip, 0)
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["source_address"] = self._source
        super().init_poolmanager(*args, **kwargs)


# ---------------------------------------------------------------- legitimate resident


class LegitResident(HttpUser):
    """One seeded resident paying for city services on a kept-alive connection."""

    # Paces each user to USER_RPS task runs per second, think time included.
    wait_time = constant_throughput(USER_RPS)

    def on_start(self):
        global _next_user
        if not _CREDENTIALS:
            # Happens when only "--tags flood" was given: Locust still creates
            # users of every class. Such a resident has nothing to do and leaves.
            global _warned
            if not _warned:
                _warned = True
                print("LegitResident: SC_USERS is not set, resident users stop at once")
            raise StopUser()
        with _next_lock:
            index = _next_user
            _next_user += 1
        self.username, self.password = _CREDENTIALS[index % len(_CREDENTIALS)]
        if _SOURCES:
            self.client.mount("https://", SourceAddressAdapter(_SOURCES[index % len(_SOURCES)]))
        self.client.verify = CA_FILE if CA_FILE else False
        self.token = None
        self.login()

    def login(self):
        """POST /api/login; keeps the bearer token. Counted as its own request type."""
        with self.client.post("/api/login", json={"user": self.username, "password": self.password},
                              name="/api/login", catch_response=True) as r:
            STATUS["legit"][r.status_code] += 1
            token = None
            if r.status_code == 200:
                try:
                    token = r.json().get("token")
                except ValueError:
                    token = None
            if token:
                self.token = token
                r.success()
            else:
                self.token = None
                r.failure("login failed: HTTP %s" % r.status_code)

    def pay(self, flow):
        if self.token is None:
            self.login()
            if self.token is None:
                return
        body = _body(flow, int(self.username[3:]))
        name = "/api/pay %s%s" % (body["service"], " CRYPTO" if flow == "crypto" else "")
        headers = {"Authorization": "Bearer " + self.token, "Idempotency-Key": uuid.uuid4().hex}
        with self.client.post("/api/pay", json=body, name=name, catch_response=True, headers=headers) as r:
            STATUS["legit"][r.status_code] += 1
            if r.status_code == 200:
                try:
                    committed = r.json().get("state") == "COMMITTED"
                except ValueError:
                    committed = False
                if committed:
                    r.success()
                else:
                    r.failure("200 without state COMMITTED")
            elif r.status_code == 202:
                # Accepted, outcome pending (the city's answer did not arrive in
                # time; the bank reconciles). Not a success for the latency
                # figures and not a rejection: counted on its own.
                r.failure("pending 202")
            elif r.status_code == 401:
                self.token = None          # session ended (expiresInSec, 15 minutes): log in again next time
                r.failure("401 session ended")
            elif r.status_code in (429, 503):
                # A legitimate request turned away by a defence or by overload:
                # the "legitimate rejection" figure of the report.
                r.failure("rejected %d" % r.status_code)
            elif r.status_code == 409:
                r.failure("released 409")
            else:
                r.failure("HTTP %d" % r.status_code)

    @tag("legit")
    @task(MIX.get("ev", 0))
    def pay_ev_charge(self):
        self.pay("ev")

    @tag("legit")
    @task(MIX.get("transit", 0))
    def pay_transit(self):
        self.pay("transit")

    @tag("legit")
    @task(MIX.get("utility", 0))
    def pay_utility(self):
        self.pay("utility")

    @tag("legit")
    @task(MIX.get("crypto", 0))
    def pay_crypto(self):
        self.pay("crypto")


# ---------------------------------------------------------------- flood


class FloodUser(FastHttpUser):
    """Unauthenticated attacker: no think time, no session, no valid token.

    A rejection (401, 403, 413, 429, 503) is the expected outcome and is
    counted as a completed request, so that the failure column of the flood
    run shows transport failures only (refused, reset, timed out): those are
    the requests the network layer or an exhausted server never answered.
    """

    wait_time = constant(0)
    insecure = True               # the attacker does not verify the certificate
    connection_timeout = 5.0
    network_timeout = 5.0

    def _send(self, path, body, name, headers=None):
        with self.client.post(path, json=body, name=name, headers=headers, catch_response=True) as r:
            code = r.status_code or 0
            STATUS["flood"][code] += 1
            if code in (400, 401, 403, 404, 405, 413, 415, 429, 503):
                r.success()
            elif code == 0:
                r.failure("no HTTP response (connection refused, reset or timed out)")
            elif code == 200:
                r.failure("UNEXPECTED 200: an unauthenticated request was accepted")
            else:
                r.failure("HTTP %d" % code)

    @tag("flood")
    @task(3)
    def login_flood(self):
        # Each login attempt costs the server one PBKDF2 computation unless a
        # limiter turns it away first: the CPU-exhaustion vector.
        if FLOOD_USERNAMES == "seeded":
            user = "res%03d" % random.randint(1, 200)
        else:
            user = "nouser%06d" % random.randint(0, 999999)
        self._send("/api/login", {"user": user, "password": "wrong-password"}, "flood /api/login")

    @tag("flood")
    @task(3)
    def pay_flood_no_token(self):
        body = {"service": "EV_CHARGE", "target": "charger-01", "amount": 1, "method": "FIAT"}
        self._send("/api/pay", body, "flood /api/pay (no token)")

    @tag("flood")
    @task(1)
    def pay_flood_bad_token(self):
        body = {"service": "EV_CHARGE", "target": "charger-01", "amount": 1, "method": "FIAT"}
        self._send("/api/pay", body, "flood /api/pay (forged token)",
                   headers={"Authorization": "Bearer " + "A" * 43})


# ---------------------------------------------------------------- summary


@events.quitting.add_listener
def _print_status_table(environment, **_kwargs):
    for kind in ("legit", "flood"):
        counts = STATUS[kind]
        total = sum(counts.values())
        if not total:
            continue
        print("\nHTTP status codes, %s users (%d responses):" % (kind, total))
        for code in sorted(counts):
            label = "no response" if code == 0 else str(code)
            print("  %-12s %8d  %6.2f %%" % (label, counts[code], 100.0 * counts[code] / total))
        if kind == "legit":
            rejected = counts.get(429, 0) + counts.get(503, 0)
            print("  legitimate rejections (429 + 503): %d of %d = %.3f %%" % (rejected, total, 100.0 * rejected / total))
            print("  pending (202): %d of %d = %.3f %%" % (counts.get(202, 0), total, 100.0 * counts.get(202, 0) / total))
