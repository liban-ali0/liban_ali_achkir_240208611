"""diagrams/sequence-payment.drawio and sequence-emergency.drawio."""
import sys
import textwrap
from dg import D

OUTDIR, SVGDIR = sys.argv[1], sys.argv[2]
HEAD = ('rounded=0;whiteSpace=wrap;html=1;fontSize=11;fillColor=%s;strokeColor=%s;')
LIFE = 'endArrow=none;dashed=1;strokeColor=#888888;'
CALL = 'endArrow=block;endFill=1;strokeColor=%s;fontColor=%s;verticalAlign=bottom;'
REPLY = 'endArrow=open;endSize=8;dashed=1;strokeColor=%s;fontColor=%s;verticalAlign=bottom;'
FRAME = ('shape=umlFrame;whiteSpace=wrap;html=1;width=%d;height=30;boundedLbl=1;verticalAlign=middle;align=left;'
         'spacingLeft=6;fontSize=11;fontStyle=1;container=1;collapsible=0;pointerEvents=0;fillColor=%s;strokeColor=%s;'
         'swimlaneFillColor=none;')
NOTE = ('shape=note;whiteSpace=wrap;html=1;backgroundOutline=1;size=12;align=left;verticalAlign=top;spacingLeft=6;'
        'spacingTop=2;spacingRight=12;fontSize=10;fillColor=#FFFBEA;strokeColor=#D6B656;')


class Seq:
    def __init__(self, title, parts, pitch=200, x0=120, top=90):
        self.d = D(title)
        self.x = {}
        self.top = top
        self.y = top + 110
        self.n = 0
        self.title = title
        self.texts = []
        self.frames = []
        self.parts = parts
        for i, (pid, label, fill, stroke) in enumerate(parts):
            cx = x0 + i * pitch
            self.x[pid] = cx
            self.d.v('p.' + pid, label, HEAD % (fill, stroke), cx - 80, top, 160, 60)
        self.right = x0 + (len(parts) - 1) * pitch
        self.d.v('title', '<b>%s</b>' % title, 'text;html=1;align=left;verticalAlign=middle;fontSize=16;'
                 'strokeColor=none;fillColor=none;', 40, 20, 1200, 40)

    def msg(self, a, b, label, reply=False, col='#000000', step=50, num=True):
        d = self.d
        if num:
            self.n += 1
            label = '%d. %s' % (self.n, label)
        y = self.y
        lines = label.count('<br>') + 1
        if a == b:
            x = self.x[a]
            plain_ = label.replace('<br>', ' ')
            wrapped = textwrap.wrap(plain_, 25)
            h = int(-(-(12 * len(wrapped) + 8) // 10) * 10)
            d.line([(x, y), (x + 40, y), (x + 40, y + 20), (x, y + 20)], CALL % (col, col), '', fs=10)
            tid = 't%d' % len(d.V)
            d.v(tid, '<br>'.join(wrapped), 'text;html=1;align=left;verticalAlign=top;fontSize=10;strokeColor=none;'
                'fillColor=none;whiteSpace=wrap;fontColor=%s;' % col, x + 50, y - 10, 140, h, obst=False)
            self.texts.append(tid)
            self.y = y + max(h, 30) + 30
        else:
            y += 10 * (lines - 1)
            d.line([(self.x[a], y), (self.x[b], y)], (REPLY if reply else CALL) % (col, col), label, fs=10)
            self.y = y + step
        return y

    def gap(self, h):
        self.y += h

    def frame(self, y0, y1, label, a, b, fill='none', stroke='#666666', pad=100, padr=None):
        x0, x1 = self.x[a] - pad, self.x[b] + (padr or pad)
        w = int(len(label) * 6.2 // 10 * 10 + 30)
        fid = 'fr%d' % len(self.d.V)
        self.d.v(fid, label, FRAME % (w, fill, stroke), x0, y0, x1 - x0, y1 - y0, obst=False, kind='container')
        self.frames.append(fid)
        F = self.d.V[fid]
        for t in self.texts:
            T = self.d.V[t]
            if T['parent'] is None and T['x'] >= x0 and T['x'] + T['w'] <= x1 and T['y'] >= y0 and T['y'] + T['h'] <= y1:
                T['parent'] = fid

    def note(self, x, y, w, h, text):
        self.d.v('n%d' % len(self.d.V), text, NOTE, x, y, w, h)

    def finish(self, fname):
        bottom = int(-(-self.y // 10) * 10) + 20
        self.d.order = self.frames + [i for i in self.d.order if i not in self.frames]
        for pid, cx in self.x.items():
            self.d.line([(cx, self.top + 60), (cx, bottom)], LIFE)
        self.d.write('%s/%s.drawio' % (OUTDIR, fname), '%s/%s.svg' % (SVGDIR, fname))


B, G_, O, R, P_, W = ('#DAE8FC', '#6C8EBF'), ('#D5E8D4', '#82B366'), ('#FFE6CC', '#D79B00'), ('#F8CECC', '#B85450'), \
    ('#E1D5E7', '#9673A6'), ('#FFFFFF', '#333333')

# ---------------------------------------------------------------- payment
s = Seq('Sequence: resident pays EV charging (fiat), with the lost-response branch', [
    ('res', '<b>Resident</b><br>(browser / LoadClient)') + W,
    ('api', '<b>ApiHandlers</b><br>banking :8443') + B,
    ('gate', '<b>RateLimiter,<br>AuthService</b>') + B,
    ('pay', '<b>PaymentService</b>') + B,
    ('db', '<b>Db</b><br>(H2, PreparedStatement)') + B,
    ('rec', '<b>Reconciler</b><br>(every 2 s)') + B,
    ('link', '<b>CityLink</b><br>banking-payments key') + B,
    ('proc', '<b>PaymentCommandProcessor</b><br>city :9443 (normal)') + R,
    ('gw', '<b>SecurityGateway,<br>ReplayGuard</b>') + R,
    ('out', '<b>OutcomeStore</b>') + R,
    ('ctl', '<b>CityController</b><br>(actuators)') + R,
    ('aud', '<b>AuditLog</b>') + R,
], pitch=210)
m = s.msg
m('res', 'api', 'POST /api/pay {service: EV_CHARGE, target,<br>amount, method: FIAT}; Authorization: Bearer')
m('api', 'gate', 'allow(ip)  [false: 429; worker queue full: 503]')
m('api', 'api', 'Origin check [403], body size and JSON shape [413, 400]')
m('api', 'gate', 'require(bearer): Session  [401]')
m('api', 'pay', 'pay(session, PayRequest)')
m('pay', 'db', 'one transaction: SELECT ... FOR UPDATE on the account,<br>reserve amount, insert payment RESERVED  [402 if insufficient]')
m('pay', 'link', 'command(UNLOCK_CHARGER, charger-07, {paymentId})')
m('link', 'link', 'next seq (persisted block), nonce, ts;<br>Ed25519-sign Envelope with capability token')
m('pay', 'db', 'store command text and cmdId; state SENT')
m('pay', 'link', 'send(envelope)')
m('link', 'proc', 'signed Envelope, one JSON line, mutual TLS 1.3 (port 9443)')
y_t0 = s.y - 20
s.gap(40)
m('proc', 'proc', 'verifyTransportSession(peer): CN banking, allowed address')
m('proc', 'proc', 'parse: Envelope.fromJson (strict fields and patterns)')
m('proc', 'gw', 'checkRBAC: checkToken(e, peer): token signature, expiry,<br>subject = keyId, scope UNLOCK_CHARGER:charger-*')
m('proc', 'gw', 'validateNonceAndSignature: checkSignature(e); then<br>ReplayGuard.accept(keyId, nonce, seq, ts, now)')
m('proc', 'proc', 'executeAndAudit: CommandFactory.from(e)<br>creates UnlockChargerCommand')
m('proc', 'out', 'begin(paymentId, command)  (durable marker)')
m('proc', 'ctl', 'command.execute(CityController): unlockCharger("charger-07")')
m('proc', 'aud', 'append(EXECUTED record, priority = false): idx  (returns when on disk)')
m('proc', 'proc', 'sign Receipt(cmdId, paymentId, cmdHash,<br>EXECUTED, auditIdx) with city-receipt key')
m('proc', 'out', 'put(paymentId, receipt)  (durable)')
y_t1 = s.y - 30
m('proc', 'link', 'signed Receipt', reply=True)
m('link', 'link', 'verify receipt signature and binding to cmdId')
m('link', 'pay', 'Receipt EXECUTED', reply=True)
m('pay', 'db', 'one transaction: balance and reservation down by the amount; state COMMITTED')
m('pay', 'api', 'PaymentResult(COMMITTED, receipt)', reply=True)
m('api', 'res', '200 {paymentId, state: COMMITTED, receipt}', reply=True)
s.frame(y_t0, y_t1, 'Template Method: SecureCommandProcessor.process(), fixed order', 'proc', 'aud', stroke='#D79B00', pad=110)
s.gap(40)
y_a0 = s.y - 30
s.gap(30)
c = '#B85450'
m('link', 'pay', 'IOException: no reply, timeout or unverifiable reply (outcome unknown)', reply=True, col=c)
m('pay', 'db', 'state PENDING_RECONCILE; the funds stay reserved', col=c)
m('pay', 'api', 'PaymentResult(PENDING_RECONCILE)', reply=True, col=c)
m('api', 'res', '202 {paymentId, state: PENDING_RECONCILE}', reply=True, col=c)
m('rec', 'db', 'runOnce(): payments that are due (PENDING_RECONCILE, stale SENT / RESERVED)', col=c)
m('rec', 'link', 'queryOutcome(paymentId)', col=c)
m('link', 'proc', 'signed QUERY_OUTCOME envelope (same verification steps 1 to 4)', col=c)
m('proc', 'out', 'find(paymentId)', col=c)
m('proc', 'link', 'stored EXECUTED receipt  |  UNKNOWN_PAYMENT  |  IN_DOUBT (signed)', reply=True, col=c)
m('link', 'rec', 'Receipt', reply=True, col=c)
m('rec', 'pay', 'EXECUTED for this payment id: commit', col=c)
m('pay', 'db', 'state COMMITTED (the charger was unlocked exactly once)', col=c)
y_a1 = s.y - 20
s.frame(y_a0, y_a1, 'alt: the response is lost after the city has actuated', 'res', 'aud', stroke='#B85450', pad=100)
nx = s.right + 150
s.note(nx, 200, 300, 170, '<b>Refusals on the way in</b><br>429 rate limit, 503 overload, 403 Origin, 401 session, 402 funds. '
       'Nothing is reserved and no command is sent.<br>Any failed check in the city returns a signed REJECTED receipt and an '
       'audit record; a definitive reason (BAD_INPUT, OUT_OF_SCOPE, BAD_TOKEN, BAD_SIGNATURE) for this very command releases the reservation (RELEASED).')
s.note(nx, 400, 300, 130, '<b>Idempotency</b><br>A repeated command with the same paymentId, type and target is answered with the stored receipt; '
       'the device is not actuated again and the replay check is skipped for it (hasRecordedOutcome).')
s.note(nx, y_a0, 300, 200, '<b>Other reconcile outcomes</b><br>UNKNOWN_PAYMENT: the city never accepted a command; after resendAfterMs '
       '(more than twice the 5 s replay window) the command is sent again as a new envelope (new nonce, seq and ts, same paymentId).<br>'
       'IN_DOUBT, refused query, no answer: the payment stays as it is; retried with backoff, alert reconcile_stuck. '
       'Funds are never released by timeout.')
s.finish('sequence-payment')

# ---------------------------------------------------------------- emergency
s = Seq('Sequence: Emergency Override on the priority channel while the public portal is flooded', [
    ('att', '<b>Attacker</b><br>(Kali, WAN)') + ('#F5F5F5', '#B85450'),
    ('bank', '<b>banking :8443</b><br>ApiHandlers, RateLimiter') + B,
    ('norm', '<b>city normal listener</b><br>:9443, own pool and queue') + R,
    ('off', '<b>Officer station</b><br>Safety LAN, cert officer-01') + W,
    ('em', '<b>EmergencyMain</b><br>emergency :9543') + O,
    ('auth', '<b>OfficerAuth</b>') + O,
    ('ovr', '<b>OverrideService</b><br>emergency key') + O,
    ('prio', '<b>EmergencyCommandProcessor</b><br>city :9444 (priority listener)') + R,
    ('gw', '<b>SecurityGateway,<br>ReplayGuard</b>') + R,
    ('ctl', '<b>CityController</b>') + R,
    ('aud', '<b>AuditLog</b><br>(two queues, one writer)') + R,
], pitch=210)
m = s.msg
c = '#B85450'
y0 = s.y - 30
s.gap(30)
m('att', 'bank', 'SYN flood / HTTP flood on 8443 (whole run)', col=c, num=False)
m('bank', 'bank', 'nftables limits, SYN cookies;<br>RateLimiter: 429; full queue: 503', col=c, num=False)
m('bank', 'norm', 'admitted payment commands, mTLS 9443 (tc band 1)', col=c, num=False)
m('norm', 'norm', 'bounded queue full: BUSY;<br>never grows, never borrows priority workers', col=c, num=False)
y1 = s.y - 10
s.frame(y0, y1, 'par: flood on the public path (does not interfere)', 'att', 'norm', stroke='#B85450', pad=100, padr=200)
s.y = y0 + 40
m('off', 'em', '{"op":"LOGIN", user, password}  mutual TLS 9543 (tc band 0)')
m('em', 'auth', 'login(user, password, peer): token')
m('em', 'off', '{"ok":true, "token"}', reply=True)
m('off', 'em', '{"op":"OVERRIDE", token, corridor: "corridor-a"}')
m('em', 'auth', 'officer(token)  [unknown: unauthorized + BAD_SESSION event]')
m('em', 'ovr', 'override("corridor-a")')
m('ovr', 'ovr', 'next seq, nonce, ts; Ed25519-sign Envelope<br>EMERGENCY_OVERRIDE with capability token')
m('ovr', 'prio', 'signed Envelope, own kept-alive mTLS pool to 9444 (tc band 0)')
yt0 = s.y - 20
s.gap(40)
m('prio', 'prio', 'verifyTransportSession: CN emergency;<br>parse (strict)')
m('prio', 'gw', 'checkRBAC: checkToken, scope EMERGENCY_OVERRIDE:corridor-*')
m('prio', 'gw', 'validateNonceAndSignature: checkSignature; ReplayGuard.accept')
m('prio', 'ctl', 'executeAndAudit: EmergencyOverrideCommand.execute: emergencyOverride("corridor-a")')
m('prio', 'aud', 'append(record, priority = true): written ahead of queued normal records')
yt1 = s.y - 30
m('prio', 'ovr', 'signed Receipt EXECUTED (city-receipt key)', reply=True)
m('ovr', 'ovr', 'verify receipt signature and cmdId')
m('ovr', 'em', 'Sent(receipt, command)', reply=True)
m('em', 'off', '{"ok":true, "receipt", "command"}', reply=True)
m('off', 'off', 'verify receipt; SHA-256(command) = cmdHash')
s.frame(yt0, yt1, 'Template Method: process(), same fixed order', 'prio', 'aud', stroke='#D79B00', pad=110)
s.gap(20)
yn = s.y
m('norm', 'aud', 'append(record, priority = false): waits in the normal queue; the writer serves the priority queue first', col=c, num=False)
nx = s.right + 150
s.note(nx, 200, 300, 190, '<b>Why the flood does not interfere</b><br>Separate processes and zones (banking, emergency, city); in the city, each listener has '
       'its own acceptor, worker pool, bounded queue, processor instance and replay state. Shared: the device table (one lock per device) and '
       'the audit writer, which drains the priority queue first. In the netns profile: tc band 0 for 9444 and 9543, dedicated cores.')
s.note(nx, 420, 300, 150, '<b>Measured (dev profile)</b><br>64 threads saturating the normal listener for 10 s: override ok 100/100, p99 55.3 ms; '
       'telemetry ok 100/100, p99 50.4 ms. With the split switched off and 160 threads: override ok 24/30.<br>'
       'Source: evidence/phase3/priority-isolation.txt')
s.finish('sequence-emergency')
