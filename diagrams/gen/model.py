"""Class model of the built system (taken from src/tr/smartcity) and the shared class-box
layout used by the class, overview and pattern diagram generators."""
from dg import up, plain

COL = {  # pattern -> (fill, stroke, light box fill)
    'singleton': ('#FFF2CC', '#D6B656', '#FFFBEA'),
    'command': ('#DAE8FC', '#6C8EBF', '#F2F7FF'),
    'adapter': ('#D5E8D4', '#82B366', '#F1F9F0'),
    'observer': ('#E1D5E7', '#9673A6', '#F7F1FA'),
    'template': ('#FFE6CC', '#D79B00', '#FFF6EA'),
    None: ('#FFFFFF', '#333333', None),
}

CLS = {}


def C(name, stereo=(), attrs=(), ops=(), pat=None, pkg=None):
    CLS[name] = dict(name=name, stereo=list(stereo), attrs=list(attrs), ops=list(ops), pat=pat, pkg=pkg)
    return name


def esc(lines):
    return '<br>'.join(l.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;') for l in lines)


def view(name, compact):
    c = CLS[name]
    if compact:
        return dict(c, attrs=[], ops=[])
    return c


def csize(name, compact=False):
    c = view(name, compact)
    head = 10 + 16 * (len(c['stereo']) + 1)
    wl = max([len(c['name']) * 7.6 + 24] + [len(s) * 6.0 + 20 for s in c['stereo']] +
             [len(s) * 6.1 + 16 for s in c['attrs'] + c['ops']])
    w = max(170, up(wl))
    ha = 16 * len(c['attrs']) + 8 if c['attrs'] else 0
    ho = 16 * len(c['ops']) + 8 if c['ops'] else 0
    if compact:
        return w, up(head), head, 0, 0
    h = up(head + ha + 8 + ho)
    return w, h, head, ha, ho


def emit_class(d, name, x, y, parent, compact=False, id=None):
    c = view(name, compact)
    id = id or name
    w, h, head, ha, ho = csize(name, compact)
    fill, stroke, _ = COL[c['pat']]
    nm = '<b><i>%s</i></b>' if any('abstract' in s for s in c['stereo']) else '<b>%s</b>'
    lab = ''.join('<i>%s</i><br>' % s for s in c['stereo']) + nm % name
    if compact:
        d.v(id, lab, 'rounded=0;whiteSpace=wrap;html=1;fontSize=12;verticalAlign=middle;fillColor=%s;strokeColor=%s;' % (
            fill, stroke), x, y, w, h, parent=parent)
        return w, h
    d.v(id, lab,
        'swimlane;fontStyle=0;align=center;verticalAlign=top;childLayout=stackLayout;horizontal=1;'
        'startSize=%d;horizontalStack=0;resizeParent=1;resizeParentMax=0;resizeLast=0;collapsible=0;'
        'marginBottom=0;whiteSpace=wrap;html=1;fontSize=12;fillColor=%s;strokeColor=%s;swimlaneFillColor=#FFFFFF;' % (
            head, fill, stroke),
        x, y, w, h, parent=parent, shape='class')
    tstyle = ('text;strokeColor=none;fillColor=none;align=left;verticalAlign=top;spacingLeft=4;spacingRight=4;'
              'overflow=hidden;rotatable=0;points=[[0,0.5],[1,0.5]];portConstraint=eastwest;whiteSpace=wrap;'
              'html=1;fontSize=11;')
    cy = y + head
    if ha:
        d.v(id + '.attrs', esc(c['attrs']), tstyle, x, cy, w, ha, parent=id, shape='none', kind='child', obst=False)
        cy += ha
    d.v(id + '.sep', '',
        'line;strokeWidth=1;fillColor=none;align=left;verticalAlign=middle;spacingTop=-1;spacingLeft=3;'
        'spacingRight=3;rotatable=0;labelPosition=right;points=[];portConstraint=eastwest;strokeColor=inherit;',
        x, cy, w, 8, parent=id, shape='line', kind='child', obst=False)
    cy += 8
    d.v(id + '.ops', esc(c['ops']), tstyle, x, cy, w, y + h - cy, parent=id, shape='none', kind='child', obst=False)
    return w, h


class Grp:
    """A package (folder), a pattern box (dashed, coloured) or the invisible root; rows of classes or groups."""

    def __init__(self, d, id, label, rows, kind='package', pat=None, gap=80, pad=30, head=None, compact=False):
        self.d, self.id, self.label, self.rows, self.kind, self.pat = d, id, label, rows, kind, pat
        self.gap, self.pad, self.compact = gap, pad, compact
        self.head = head if head is not None else (50 if kind == 'package' else up(15 * (label.count('<br>') + 1) + 30))

    def measure(self):
        self.rs = []
        W = 0
        H = self.head
        for row in self.rows:
            sizes = [(it.measure() if isinstance(it, Grp) else csize(it, self.compact)[:2]) for it in row]
            rw = sum(s[0] for s in sizes) + self.gap * (len(row) - 1)
            rh = max(s[1] for s in sizes)
            self.rs.append((sizes, rw, rh))
            W = max(W, rw)
            H += rh + self.gap
        H = H - self.gap + self.pad
        self.lw = up(max(len(l) for l in plain(self.label)) * (7.4 if self.kind == 'package' else 6.3) + 30) if self.label else 0
        self.w, self.h = up(max(W + 2 * self.pad, self.lw + 20)), up(H)
        return self.w, self.h

    def place(self, x, y, parent=None):
        d = self.d
        if self.kind == 'package':
            d.obstacle(x, y, self.lw, 20)
            d.v(self.id, self.label,
                'shape=folder;fontStyle=1;tabWidth=%d;tabHeight=26;tabPosition=left;html=1;whiteSpace=wrap;'
                'verticalAlign=top;align=left;spacingLeft=10;spacingTop=2;fontSize=13;container=1;collapsible=0;'
                'recursiveResize=0;fillColor=#F8F9FA;strokeColor=#5F6B7A;' % min(self.lw, self.w - 20),
                x, y, self.w, self.h, parent=parent, obst=False, kind='container')
        elif self.kind == 'pattern':
            fill, stroke, light = COL[self.pat]
            d.obstacle(x, y, min(self.lw, self.w), self.head - 20)
            d.v(self.id, self.label,
                'rounded=1;arcSize=3;dashed=1;dashPattern=8 4;strokeWidth=2;html=1;whiteSpace=wrap;verticalAlign=top;'
                'align=left;spacingLeft=10;spacingTop=2;fontSize=12;container=1;collapsible=0;recursiveResize=0;'
                'fillColor=%s;strokeColor=%s;fontColor=#1A1A1A;' % (light, stroke),
                x, y, self.w, self.h, parent=parent, obst=False, kind='container')
        me = self.id if self.kind != 'root' else None
        cy = y + self.head
        for row, (sizes, rw, rh) in zip(self.rows, self.rs):
            cx = x + self.pad
            for it, s in zip(row, sizes):
                if isinstance(it, Grp):
                    it.place(cx, cy, me)
                else:
                    emit_class(self.d, it, cx, cy, me, self.compact)
                cx += s[0] + self.gap
            cy += rh + self.gap


# edge styles
GEN = 'endArrow=block;endSize=12;endFill=0;strokeColor=#000000;'
REAL = 'endArrow=block;endSize=12;endFill=0;dashed=1;strokeColor=#000000;'
ASSOC = 'endArrow=open;endSize=8;endFill=0;strokeColor=#000000;'
DEP = 'endArrow=open;endSize=8;endFill=0;dashed=1;strokeColor=#000000;'
REMOTE = 'endArrow=open;endSize=8;endFill=0;dashed=1;strokeColor=#B85450;fontColor=#B85450;'
AGGR = 'endArrow=open;endSize=8;endFill=0;startArrow=diamondThin;startSize=14;startFill=0;strokeColor=#000000;'
COMP = 'endArrow=open;endSize=8;endFill=0;startArrow=diamondThin;startSize=14;startFill=1;strokeColor=#000000;'

LEGEND_NOTE = ('Hollow triangle, solid line: generalisation. Hollow triangle, dashed line: realisation.<br>'
               'Open arrow, solid: association. Open arrow, dashed: dependency. Diamond: aggregation / composition.<br>'
               'Red dashed «remote»: call that crosses a process and zone boundary over the network.')


def legend(d, x, y, w=1500, note=LEGEND_NOTE):
    d.v('legend', '<b>Legend</b>', 'rounded=0;html=1;whiteSpace=wrap;verticalAlign=top;align=left;spacingLeft=8;'
        'fontSize=12;container=1;collapsible=0;fillColor=#FFFFFF;strokeColor=#5F6B7A;', x, y, w, 100)
    cx = x + 20
    for k, name in (('singleton', 'Singleton'), ('command', 'Command'), ('adapter', 'Adapter'),
                    ('observer', 'Observer'), ('template', 'Template Method')):
        d.v('legend.' + k, name, 'rounded=0;html=1;whiteSpace=wrap;fontSize=11;fillColor=%s;strokeColor=%s;' % COL[k][:2],
            cx, y + 40, 130, 30, parent='legend', kind='child', obst=False)
        cx += 150
    d.v('legend.note', note, 'text;html=1;align=left;verticalAlign=middle;fontSize=10;strokeColor=none;fillColor=none;'
        'whiteSpace=wrap;', cx, y + 5, x + w - cx - 10, 90, parent='legend', kind='child', obst=False)


# =====================================================================================
# The classes. Members are the public (and, for the template, protected) ones in the code.
# =====================================================================================
p = 'common'
C('Json', ['«utility»'], [], ['+ parse(text): Object', '+ parseObject(text): Map<String, Object>', '+ write(value): String',
                               '+ canonical(map): byte[]', '+ requireKeys(map, keys...)'], pkg=p)
C('JsonException', ['«exception»'], [], [], pkg=p)
C('Config', [], [], ['+ load(file): Config', '+ of(values): Config', '+ get(key): String', '+ get(key, dflt): String',
                     '+ getInt(key): int', '+ getBool(key): boolean'], pkg=p)
C('Crypto', ['«utility»'], [],
  ['+ newEd25519(): KeyPair', '+ sign(key, data): byte[]', '+ verify(key, data, sig): boolean',
   '+ sha256(data): byte[]', '+ hmacSha256(key, data): byte[]', '+ newNonce(): String',
   '+ constantTimeEquals(a, b): boolean', '+ loadPrivate(file): PrivateKey', '+ loadPublic(file): PublicKey'], pkg=p)
C('KeyRegistry', [], ['- keys: Map<String, PublicKey>'], ['+ load(dir): KeyRegistry', '+ of(keys): KeyRegistry',
                                                          '+ get(keyId): PublicKey'], pkg=p)
C('TlsContexts', ['«utility»'], [], ['+ server(p12, pw, trust, trustPw): SSLContext',
                                     '+ client(p12, pw, trust, trustPw): SSLContext',
                                     '+ restrict(params): SSLParameters'], pkg=p)
C('Envelope', ['«record»'],
  ['v: int', 'type: String', 'target: String', 'params: Map<String, Object>', 'issuer: String', 'keyId: String',
   'cap: String', 'nonce: String', 'seq: long', 'ts: long', 'sig: String'],
  ['+ create(type, target, params, issuer,', '    keyId, cap, seq, ts, key): Envelope', '+ canonicalBytes(): byte[]',
   '+ cmdId(): String', '+ verify(key: PublicKey): boolean', '+ toJson(): String', '+ fromJson(json): Envelope'], pkg=p)
C('Receipt', ['«record»'],
  ['cmdId: String', 'paymentId: String', 'cmdHash: String', 'status: String', 'reason: String',
   'auditIdx: long', 'ts: long', 'sig: String'],
  ['+ create(..., key: PrivateKey): Receipt', '+ verify(key: PublicKey): boolean', '+ toJson(): String',
   '+ fromJson(json): Receipt'], pkg=p)
C('CapabilityToken', ['«record»'],
  ['id: String', 'subject: String', 'role: String', 'scopes: List<String>', 'exp: long', 'sig: String'],
  ['+ issue(..., authority: PrivateKey)', '+ verify(authority: PublicKey): boolean',
   '+ permits(type, target): boolean', '+ encode(): String', '+ decode(s): CapabilityToken'], pkg=p)
C('LineServer', [], ['name: String', 'needClientAuth: boolean', 'allowedCns: Set<String>', 'workers: int',
                     'queueCapacity: int', 'busyReply: String'],
  ['+ start()', '+ stop()', '+ queued(): int', '+ port(): int'], pkg=p)
C('LineHandler', ['«interface»'], [], ['+ handle(line, peer: PeerInfo): String'], pkg=p)
C('LineClient', [], ['timeoutMs: int'], ['+ request(line): String', '+ close()'], pkg=p)
C('PeerInfo', ['«record»'], ['address: InetAddress', 'certCn: String'], [], pkg=p)

p = 'gateway'
C('SecurityGateway', ['«Singleton»'],
  ['- Holder.INSTANCE: SecurityGateway {static}', '- trust: Trust(keys, authority) {volatile}'],
  ['- SecurityGateway()', '+ getInstance(): SecurityGateway {static}', '+ init(keys: KeyRegistry, authority: PublicKey)',
   '+ verifyToken(e, peer): CapabilityToken', '+ checkToken(e, peer): CapabilityToken',
   '+ checkSignature(e: Envelope)', '+ resetForTests()'], pat='singleton', pkg=p)
C('Reason', ['«enumeration»'],
  ['BAD_SESSION', 'BAD_TOKEN', 'OUT_OF_SCOPE', 'BAD_SIGNATURE', 'STALE_TIMESTAMP', 'REPLAY_NONCE',
   'REPLAY_SEQUENCE', 'BAD_INPUT', 'BUSY', 'INTERNAL'], [], pkg=p)
C('RejectedException', ['«exception»'], ['- reason: Reason'], ['+ reason(): Reason'], pkg=p)
C('RejectionListener', ['«interface»'], [], ['+ onRejected(processor, reason,', '    detail, peer: PeerInfo)'], pkg=p)
C('TelemetryReply', ['«record»'], ['cmdId: String', 'cmdHash: String', 'status: String',
                                   'readings: Map<String, Object>', 'auditIdx: long', 'ts: long', 'sig: String'],
  ['+ create(..., key: PrivateKey)', '+ verify(key: PublicKey): boolean', '+ toJson(): String'], pkg=p)
C('ReplayGuard', [], ['windowMs: long', 'seqWindow: int', 'per issuer: nonces, highest seq, bitmap'],
  ['+ accept(issuer, nonce, seq, ts, nowMs)', '+ flush()'], pkg=p)
C('SecureCommandProcessor', ['«Template Method: AbstractClass» {abstract}', '«Command: Invoker»'],
  ['- replay: ReplayGuard', '- audit: AuditLog', '- receiptKey: PrivateKey', '- allowedPeers: Set<InetAddress>',
   '- listener: RejectionListener'],
  ['+ process(line, peer): String {final}  // template method',
   '# verifyTransportSession(peer)  // step 1',
   '# checkRBAC(e, peer)  // step 3 (after strict parse)',
   '# validateNonceAndSignature(e)  // step 4',
   '# executeAndAudit(e, cmdHash, peer): String  // step 5',
   '# allowedPeerCns(): Set<String> {abstract}',
   '# allowedTypes(): Set<String> {abstract}',
   '# auditPriority(): boolean  // hook',
   '# idempotencyKey(e): String  // hook',
   '# hasRecordedOutcome(e): boolean  // hook',
   '# answerWithoutActuation(e, cmdHash, peer): String  // hook',
   '# beforeActuation(e, command)  // hook',
   '# afterActuation(e, receipt)  // hook',
   '# receipt(...): Receipt {final}', '# audit(...): long {final}',
   '+ setRejectionListener(l) {final}'], pat='template', pkg=p)
C('PaymentCommandProcessor', ['«Template Method: ConcreteClass»'],
  ['- outcomes: OutcomeStore', 'listener 9443, peer CN banking'],
  ['# allowedPeerCns(): {banking}', '# allowedTypes(): UNLOCK_CHARGER,', '    OPEN_TRANSIT_GATE, THROTTLE_METER,',
   '    QUERY_OUTCOME', '# checkRBAC(e, peer)', '# idempotencyKey(e): paymentId', '# hasRecordedOutcome(e)',
   '# answerWithoutActuation(...)', '# beforeActuation(e, command)  // BEGIN marker',
   '# afterActuation(e, receipt)  // DONE + receipt'], pat='template', pkg=p)
C('EmergencyCommandProcessor', ['«Template Method: ConcreteClass»'],
  ['listener 9444, peer CN emergency | monitor'],
  ['# allowedPeerCns(): {emergency, monitor}', '# allowedTypes(): EMERGENCY_OVERRIDE,',
   '    TOGGLE_STREETLIGHT, GET_TELEMETRY', '# auditPriority(): true',
   '# answerWithoutActuation(...)  // telemetry', '+ setAuditPriority(on)'], pat='template', pkg=p)

p = 'city'
C('CityController', ['«Singleton»', '«Command: Receiver»'],
  ['- Holder.INSTANCE: CityController {static}', '- devices: Map<String, Device>  // one lock each'],
  ['- CityController()', '+ getInstance(): CityController {static}', '+ unlockCharger(id): String', '+ openGate(id): String',
   '+ throttleMeter(id, percent): String', '+ setStreetlight(id, on): String',
   '+ emergencyOverride(corridor): String', '+ telemetry(segment): Map<String, Object>',
   '+ hasDevice(id): boolean', '+ deviceState(id): String'], pat='singleton', pkg=p)
C('ActuationCommand', ['«interface»', '«Command: Command»'], [],
  ['+ type(): String', '+ target(): String', '+ execute(c: CityController): String'], pat='command', pkg=p)
for n, extra, call in (('UnlockChargerCommand', [], 'c.unlockCharger(target)'),
                       ('OpenTransitGateCommand', [], 'c.openGate(target)'),
                       ('ThrottleMeterCommand', ['percent: int'], 'c.throttleMeter(target, percent)'),
                       ('ToggleStreetlightCommand', ['on: boolean'], 'c.setStreetlight(target, on)'),
                       ('EmergencyOverrideCommand', [], 'c.emergencyOverride(target)')):
    C(n, ['«record»', '«Command: ConcreteCommand»'], ['target: String'] + extra,
      ['+ type(): String', '+ execute(c): String', '    // ' + call], pat='command', pkg=p)
C('CommandFactory', ['«Command: Client (simple factory)»'], [], ['+ from(e: Envelope): ActuationCommand {static}'],
  pat='command', pkg=p)
C('OutcomeStore', [], ['journal: BEGIN / DONE per paymentId'],
  ['+ find(paymentId): Optional<Receipt>', '+ inDoubt(paymentId): boolean', '+ begin(paymentId, command)',
   '+ put(paymentId, r: Receipt)'], pkg=p)
C('TelemetrySource', [], [], ['+ baseLoadKw(segment): long {static}', '+ read(segment, throttledMeters, nowMs): Map'], pkg=p)
C('CityMain', [], ['normal: LineServer (9443)', 'priority: LineServer (9444)', 'bus: SecurityEventBus'],
  ['+ start()', '+ stop()', '+ setCheckpointSink(sink)', '+ setRejectionListener(l)', '+ main(args) {static}'], pkg=p)

p = 'audit'
C('AuditLog', [], ['line: idx|ts|prevHash|record|hash', 'one writer thread, two queues', 'checkpointEvery, checkpointMs'],
  ['+ append(record, priority): long', '+ lastIdx(): long', '+ queued(): int', '+ close()'], pkg=p)
C('Checkpoint', ['«record»'], ['idx: long', 'headHash: String', 'ts: long', 'sig: String'],
  ['+ create(idx, headHash, ts, key)', '+ verify(auditKey): boolean', '+ appendTo(witnessDir)',
   '+ readAll(witnessDir): List<Checkpoint>'], pkg=p)
C('WitnessClient', ['Consumer<Checkpoint>'], ['bounded queue, retry thread'],
  ['+ accept(c: Checkpoint)', '+ pending(): int', '+ delivered(): long', '+ refused(): long'], pkg=p)
C('WitnessStore', [], ['dir: Path', 'conflicts.log'],
  ['+ handler(): LineHandler', '+ accept(checkpointJson): String', '+ setConflictListener(l)', '+ lastIdx(): long',
   '+ conflictCount(): long', '+ acknowledgeConflicts(dir) {static}'], pkg=p)
C('AuditVerifier', [], [], ['+ verifyChainOnly(log): Result {static}', '+ verify(log, witnessDir, auditKey): Result {static}',
                            '+ main(args) {static}'], pkg=p)

p = 'banking'
C('BankingMain', [], ['HttpsServer :8443', 'intake pool -> bounded worker pool'],
  ['+ start()', '+ stop()', '+ main(args) {static}'], pkg=p)
C('ApiHandlers', ['HttpHandler'], ['POST /api/login, /api/logout, /api/pay', 'GET /api/balance, /api/history, /api/payment',
                                   'gates: 429, 503, 403, 404/405, 413/415, 400, 401'],
  ['+ handle(exchange)'], pkg=p)
C('RateLimiter', [], ['perIpRate, perIpBurst', 'globalRate, maxTracked'],
  ['+ allow(ip: InetAddress): boolean', '+ tracked(): int'], pkg=p)
C('TokenBucket', [], ['- ratePerSec: double', '- burst: double', '- tokens: double'],
  ['+ tryTake(nowNanos): boolean', '+ lastUsed(): long'], pkg=p)
C('AuthService', [], ['PBKDF2-HMAC-SHA256, lockout'],
  ['+ login(user, password, source): String', '+ require(bearer): Session', '+ logout(bearer)', '+ seed(seedFile)'], pkg=p)
C('AuthException', ['«exception»'], [], [], pkg=p)
C('Session', ['«record»'], ['userId: long', 'role: String'], [], pkg=p)
C('PaymentService', [], ['FINAL_REASONS: Set<String>', 'states: RESERVED, SENT, COMMITTED,', '  RELEASED, PENDING_RECONCILE'],
  ['+ pay(s: Session, q: PayRequest): PaymentResult', '+ find(s, paymentId): Optional<PaymentResult>',
   '+ balance(s): Balance', '+ history(s): List<HistoryEntry>', '+ refundState(paymentId): String'], pkg=p)
C('PaymentResult', ['«record»'], ['paymentId: String', 'state: String', 'receipt: Receipt'], [], pkg=p)
C('PaymentException', ['«exception»'], ['status: int', 'code: String'], [], pkg=p)
C('Db', [], ['H2, connection pool'], ['+ migrate()', '+ get(): Connection', '+ close()'], pkg=p)
C('CityLink', [], ['keyId: String', 'capToken: String', 'seqFile: Path (blocks)', 'transport: Transport'],
  ['+ pool(ctx, local, remote, timeoutMs, size): Transport {static}', '+ command(type, target, params): Envelope',
   '+ send(command: Envelope): Receipt', '+ queryOutcome(paymentId): Receipt'], pkg=p)
C('Reconciler', [], ['settings: resendAfterMs, backoffMs,', '  maxBackoffMs, alertAfter'],
  ['+ start(periodMs)', '+ stop()', '+ runOnce(): int'], pkg=p)
C('DelinquencyJob', [], ['graceMs: long', 'percent: int'], ['+ start(periodMs)', '+ stop()', '+ runOnce(): int',
                                                            '+ meterFor(username): String {static}'], pkg=p)
C('BankMetrics', ['«interface»'], ['NONE: BankMetrics'], ['+ count(name)', '+ timing(name, micros)', '+ gauge(name, value)',
                                                          '+ alert(name, detail)', '+ of(emitter): BankMetrics {static}'], pkg=p)

p = 'crypto'
C('CryptoPaymentProvider', ['«interface»', '«Adapter: Target»'], ['Quote(quoteId, asset, assetUnits, expiresTs)',
                                                                  'Settlement(quoteId, confirmed)'],
  ['+ quote(asset, fiatMinor): Quote', '+ settle(quoteId, txRef): Settlement'], pat='adapter', pkg=p)
C('ThirdPartyCryptoApi', ['«interface»', '«Adapter: Adaptee» (untrusted)'], [],
  ['+ call(method, rawArgs): String', '    // "OK;key=value;..." or "ERR;reason"'], pat='adapter', pkg=p)
C('SimulatedCryptoApi', ['«Adapter: Adaptee implementation»'], ['assets: BTC, ETH, USDT', 'fault: Fault (test hook)'],
  ['+ call(method, rawArgs): String', '+ setFault(fault)'], pat='adapter', pkg=p)
C('CryptoGatewayAdapter', ['«Adapter: Adapter»'], ['- api: ThirdPartyCryptoApi', '- clockMs: LongSupplier'],
  ['+ quote(asset, fiatMinor): Quote', '+ settle(quoteId, txRef): Settlement',
   '- call(method, args, fields): Map<String, String>'], pat='adapter', pkg=p)
C('Sanitizer', ['«utility»'], [], ['+ asset(v): String', '+ txRef(v): String', '+ quoteId(v): String', '+ fiatMinor(v): long',
                                  '+ assetUnits(v): long', '+ expiry(expiresTs, nowMs): long', '+ reply(v): String',
                                  '+ number(v): long'], pkg=p)
C('CryptoException', ['«exception»'], ['code: Code (BAD_REQUEST, BAD_REPLY, ...)'], ['+ code(): Code'], pkg=p)
C('CryptoMain', ['«Adapter: Client» (sandbox process)'], ['LineServer :9100, allowed CN banking', 'no command key, no token'],
  ['+ handler(provider, faultTarget): LineHandler {static}', '+ start()', '+ stop()', '+ main(args) {static}'],
  pat='adapter', pkg=p)
C('CryptoClient', ['«Adapter: Client» (in the banking process)'],
  ['TIMEOUT_MS = 100', 'circuit breaker', 're-validates every reply field'],
  ['+ connect(ctx, local, remote): CryptoClient {static}', '+ quote(asset, fiatMinor): Quote',
   '+ settle(quoteId, txRef): Settlement'], pat='adapter', pkg=p)

p = 'emergency'
C('EmergencyMain', [], ['LineServer :9543, CN officer-01', 'ops: LOGIN, OVERRIDE, STREETLIGHT, LOGOUT'],
  ['+ start()', '+ stop()', '+ main(args) {static}'], pkg=p)
C('OfficerAuth', [], ['PBKDF2, lockout, sessions'], ['+ login(user, password, peer): String', '+ officer(token): String',
                                                    '+ logout(token)'], pkg=p)
C('OverrideService', [], ['key emergency + capability token', 'own connection pool to city:9444', 'seq.state (blocks)'],
  ['+ override(corridor): Sent', '+ streetlight(id, on): Sent'], pkg=p)

p = 'monitoring'
C('SecurityEvent', ['«record»'], ['proc: String', 'kind: String  // REJECTED | ALERT | ...', 'reason: Reason', 'detail: String',
                                  'ts: long'],
  ['+ rejected(proc, reason, detail) {static}', '+ of(proc, kind, detail) {static}'], pkg=p)
C('SecurityEventObserver', ['«interface»', '«Observer: Observer»'], [], ['+ onEvent(e: SecurityEvent)'], pat='observer', pkg=p)
C('SecurityEventBus', ['«Observer: Subject»'],
  ['- observers: CopyOnWriteArrayList', '- queue: bounded BlockingQueue', '- dispatcher: daemon thread'],
  ['+ getDefault(): SecurityEventBus {static}', '+ subscribe(o: SecurityEventObserver)', '+ unsubscribe(o)',
   '+ publish(e: SecurityEvent): boolean', '+ dropped(): long', '+ observerErrors(): long', '+ close()'],
  pat='observer', pkg=p)
C('MetricsObserver', ['«Observer: ConcreteObserver»'], ['- emitter: MetricEmitter'],
  ['+ onEvent(e)  // reject.<reason> counter', '+ count(reason): long', '+ counts(): Map<String, Long>'],
  pat='observer', pkg=p)
C('AuditObserver', ['«Observer: ConcreteObserver»'], ['- log: AuditLog', 'MAX_PER_SECOND cap'],
  ['+ onEvent(e)  // SECURITY_EVENT record', '+ written(): long', '+ failed(): long'], pat='observer', pkg=p)
C('AlertObserver', ['«Observer: ConcreteObserver»'], ['- emitter: MetricEmitter'],
  ['+ onEvent(e)  // alert.<reason>, coalesced'], pat='observer', pkg=p)
C('Histogram', [], ['log-scale buckets'], ['+ record(micros)', '+ count(): long', '+ percentile(p): long',
                                          '+ snapshotAndReset(): Histogram'], pkg=p)
C('MetricEmitter', [], ['proc: String', 'key: byte[] (HMAC-SHA256)', 'UDP, once a second'],
  ['+ forService(cfg, proc, keyFile) {static}', '+ count(name)', '+ timing(name, micros)', '+ gauge(name, value)',
   '+ alert(name, detail)', '+ alertCoalesced(name, detail)', '+ flush()', '+ dropped(): long'], pkg=p)
C('MetricCollector', [], ['keys: Map<String, byte[]>', 'sources: Map<String, InetAddress>',
                          'records: Snapshot, ProcView, Alert, Timing'],
  ['+ start()', '+ stop()', '+ current(): Snapshot', '+ rejectedTotal(): long'], pkg=p)
C('RateCap', [], ['per-second budget'], [], pkg=p)
C('MonitorMain', [], ['UDP :9700 metrics', 'mTLS :9701 checkpoints (witness)', 'telemetry probe, metrics.csv'],
  ['+ snapshot(): Snapshot', '+ probes(): List<ProbeView>', '+ audit(): AuditView', '+ raiseAlert(name, detail)',
   '+ setHeadless(h)', '+ start()', '+ stop()', '+ main(args) {static}'], pkg=p)

p = 'gui'
C('DashboardModel', ['«interface»'], ['ProbeView(name, attempts, ok, late, failed, availability)',
                                      'AuditView(lastIdx, lastWitnessedIdx, lastWitnessedTs, verifierStatus)'],
  ['+ snapshot(): MetricCollector.Snapshot', '+ probes(): List<ProbeView>', '+ audit(): AuditView'], pkg=p)
C('Dashboard', ['JFrame'], ['Swing timer, 1 s'], ['+ showWindow()', '+ close()'], pkg=p)
C('DashboardPanel', ['JPanel'], ['title bar, 9 tiles, 2 charts,', 'zones, audit, alert table'],
  ['+ refresh()', '+ layoutNow()', '+ alertModel(): AlertTableModel'], pkg=p)
C('ChartPanel', ['JPanel'], ['rolling 120 s, threshold line'], ['+ setThreshold(value, label)', '+ addSample(timeMs, values...)'], pkg=p)
C('AlertTableModel', ['AbstractTableModel'], ['Time, Process, Alert, Detail, Source'],
  ['+ setAlerts(oldestFirst)', '+ severity(a): Severity {static}'], pkg=p)
C('Figures', ['«record»'], ['p50Ms, p95Ms, p99Ms', 'offered, successful, rejected', 'errorPct, rejectPct',
                            'emergencyAvail, telemetryAvail', 'cmdP95Ms, queueDepth, ...'],
  ['+ of(snapshot, probes): Figures {static}'], pkg=p)
C('ZoneState', ['«enumeration»'], ['UP', 'STALE  // > 3 s', 'DOWN  // > 10 s'], ['+ derive(lastSeen, now) {static}'], pkg=p)
C('MetricNames', ['«utility»'], ['pay.latency, pay.ok, cmd.latency, ...'], [], pkg=p)
C('Theme', ['«utility»'], ['colours, fonts, Level'], [], pkg=p)
C('DashboardDemo', [], ['DemoModel implements DashboardModel'], ['+ renderSnapshot(seconds): BufferedImage {static}',
                                                               '+ main(args) {static}'], pkg=p)

p = 'legacy'
C('LegacyFileWatcher', ['«Observer: Subject»'], ['dir: Path', 'glob: String', 'settleMs: long',
                                                 '- observers: List<FileEventObserver>'],
  ['+ subscribe(o: FileEventObserver)', '+ unsubscribe(o)', '+ start()', '+ stop()', '+ matches(file): boolean',
   '+ read(file): byte[]'], pat='observer', pkg=p)
C('FileEventObserver', ['«interface»', '«Observer: Observer»'], [], ['+ onFile(file: Path, modifiedMs: long)'],
  pat='observer', pkg=p)
C('EmailObserver', ['«Observer: ConcreteObserver»'], ['- export: TimestampedExport', '- transport: Transport',
                                                      'Transport.deliver(from, to, subject, body, attachment)'],
  ['+ onFile(file, modifiedMs)', '+ emlFile(dir): Transport {static}'], pat='observer', pkg=p)
C('ConsoleObserver', ['«Observer: ConcreteObserver»'], [], ['+ onFile(file, modifiedMs)'], pat='observer', pkg=p)
C('CoalescingObserver', ['«Observer: ConcreteObserver»', '(decorator: rate limit)'],
  ['- delegate: FileEventObserver', '- intervalMs: long'], ['+ onFile(file, modifiedMs)', '+ close()'], pat='observer', pkg=p)
C('TimestampedExport', [], ['exportDir: Path (rwx------)', 'NAME_yyyyMMdd_HHmmss.txt'],
  ['+ export(source): Path', '+ readRegularFile(source): byte[] {static}'], pkg=p)
C('LegacyRecords', ['«utility»'], [], ['+ summarise(data): Summary {static}', '+ guessCharset(data): Charset {static}'], pkg=p)
C('SmtpClient', [], ['implicit TLS 465 or STARTTLS 587', 'AUTH LOGIN'],
  ['+ send(from, to, subject, body, attachment)', '+ buildMessage(...): byte[] {static}', '+ startTls(on): SmtpClient'], pkg=p)
C('LegacyMain', [], ['env: LEGACY_DIR, EXPORT_DIR,', '  SMTP_*, MAIL_FROM, MAIL_TO'],
  ['+ start(env, args, out): Running {static}', '+ main(args) {static}'], pkg=p)

p = 'tools'
C('Provision', [], ['CA, certificates, keys, tokens'], ['+ provision(runDir, force) {static}', '+ main(args) {static}'], pkg=p)
C('AttackClient', [], ['Result(name, blocked, reply, auditIdx)'], ['+ cases(): List<String> {static}', '+ run(name): Result',
                                                                  '+ runAll(out): List<Result>', '+ main(args) {static}'], pkg=p)
C('LoadClient', [], ['Options, Summary, FlowStats', 'open-loop arrivals, flood option'],
  ['+ run(options, log): Summary {static}', '+ main(args) {static}'], pkg=p)
C('AvailabilityProbe', [], ['hz: int', 'deadlineMs: int', 'Result(name, attempts, ok, late, failed)'],
  ['+ start()', '+ stop(): Result', '+ current(): Result', '+ probeServices(cfg, ...) {static}', '+ main(args) {static}'], pkg=p)
C('OfficerOverrideCall', ['Callable<Boolean>'], ['officer station: mTLS + login'], ['+ call(): Boolean'], pkg=p)
C('TelemetryCall', ['Callable<Boolean>'], ['monitor identity, GET_TELEMETRY'], ['+ call(): Boolean'], pkg=p)
C('SigBenchmark', [], ['HMAC-SHA256, Ed25519,', 'ECDSA P-256, RSA-2048'], ['+ main(args) {static}'], pkg=p)
C('RunExperiment', [], ['profile, scenario, repeats'], ['+ main(args) {static}'], pkg=p)
