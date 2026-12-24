"""diagrams/pattern-*.drawio: one focused class diagram per design pattern, full members, role labels."""
import copy
import sys
from dg import D
import model as M
import edges

OUTDIR, SVGDIR = sys.argv[1], sys.argv[2]
ROLE_MARKS = ('Singleton', 'Command:', 'Adapter:', 'Observer:', 'Template Method:', '(decorator')
BASE = copy.deepcopy(M.CLS)
ST = dict(GEN=M.GEN, REAL=M.REAL, ASSOC=M.ASSOC, DEP=M.DEP, REMOTE=M.REMOTE, AGGR=M.AGGR, COMP=M.COMP)


def build(fname, pat, title, note, rows, roles, skip=(), gap=110):
    """rows: list of rows of class names; roles: class -> role label in this pattern."""
    M.CLS.clear()
    M.CLS.update(copy.deepcopy(BASE))
    for row in rows:
        for n in row:
            c = M.CLS[n]
            keep = [s for s in c['stereo'] if not any(k in s for k in ROLE_MARKS)]
            if any('abstract' in s for s in c['stereo']):
                keep.append('{abstract}')
            c['stereo'] = keep + (['«%s»' % roles[n]] if n in roles else [])
            c['pat'] = pat if n in roles else None
    d = D(title)
    root = M.Grp(d, 'root', '', rows, kind='root', gap=gap, pad=40, head=200)
    root.measure()
    root.place(0, 0)
    w = max(root.w, 1500)
    d.v('title', '<b>%s</b>' % title, 'text;html=1;align=left;verticalAlign=middle;fontSize=16;strokeColor=none;'
        'fillColor=none;', 40, 20, 900, 30)
    fill, stroke, light = M.COL[pat]
    d.v('note', note, 'shape=note;whiteSpace=wrap;html=1;backgroundOutline=1;size=14;align=left;verticalAlign=top;'
        'spacingLeft=8;spacingTop=4;spacingRight=16;fontSize=11;fillColor=%s;strokeColor=%s;' % (light, stroke),
        40, 60, w - 80, 110)
    edges.add(d, ST, skip=skip)
    d.write('%s/%s.drawio' % (OUTDIR, fname), '%s/%s.svg' % (SVGDIR, fname))


build('pattern-singleton', 'singleton', 'Singleton pattern: SecurityGateway and CityController',
      '<b>Intent here.</b> Exactly one SecurityGateway decides whether a command is authentic and authorised, and exactly one '
      'CityController owns the device table, so both listeners of the city process apply the same keys, rules and device locks.<br>'
      '<b>Roles.</b> Singleton = SecurityGateway, CityController. Both use the initialisation-on-demand holder idiom '
      '(private constructor, private static class Holder { static final INSTANCE }, getInstance()), which is lazy and thread-safe without locking.<br>'
      '<b>Clients.</b> SecureCommandProcessor calls SecurityGateway.getInstance() in checkRBAC and validateNonceAndSignature and passes '
      'CityController.getInstance() to ActuationCommand.execute(); CommandFactory asks the controller whether a device exists.<br>'
      'Yellow = Singleton participants; white = collaborators.',
      [['SecurityGateway', 'CityController'],
       ['KeyRegistry', 'CapabilityToken', 'SecureCommandProcessor', 'CommandFactory', 'TelemetrySource']],
      {'SecurityGateway': 'Singleton', 'CityController': 'Singleton'},
      skip={('SecureCommandProcessor', 'CommandFactory')})

build('pattern-command', 'command', 'Command pattern: ActuationCommand hierarchy',
      '<b>Intent here.</b> A verified request to change a device is an object, decoupled from the code that received and checked it. '
      'The request travels as a signed Envelope (Ed25519 signature, nonce, sequence number, capability token); only after all checks is it turned into a command object.<br>'
      '<b>Roles.</b> Command = ActuationCommand. ConcreteCommand = UnlockChargerCommand, OpenTransitGateCommand, ThrottleMeterCommand, '
      'ToggleStreetlightCommand, EmergencyOverrideCommand (records). Client = CommandFactory (validates target and parameters, creates the command). '
      'Invoker = SecureCommandProcessor.executeAndAudit(). Receiver = CityController.<br>'
      'Blue = Command participants; white = collaborators.',
      [['Envelope', 'SecureCommandProcessor', 'CommandFactory', 'CityController'],
       ['ActuationCommand'],
       ['UnlockChargerCommand', 'OpenTransitGateCommand', 'ThrottleMeterCommand', 'ToggleStreetlightCommand',
        'EmergencyOverrideCommand']],
      {'ActuationCommand': 'Command', 'UnlockChargerCommand': 'ConcreteCommand', 'OpenTransitGateCommand': 'ConcreteCommand',
       'ThrottleMeterCommand': 'ConcreteCommand', 'ToggleStreetlightCommand': 'ConcreteCommand',
       'EmergencyOverrideCommand': 'ConcreteCommand', 'CommandFactory': 'Client (simple factory)',
       'SecureCommandProcessor': 'Invoker', 'CityController': 'Receiver'})

build('pattern-adapter', 'adapter', 'Adapter pattern: CryptoGatewayAdapter in the crypto sandbox',
      '<b>Intent here.</b> The third-party cryptocurrency API is stringly typed and untrusted. The adapter offers the bank a clean, typed interface '
      'and is the single place where every foreign reply is sanitised; anything unexpected becomes a CryptoException.<br>'
      '<b>Roles.</b> Target = CryptoPaymentProvider. Adapter = CryptoGatewayAdapter. Adaptee = ThirdPartyCryptoApi (SimulatedCryptoApi stands in for the vendor). '
      'Clients = CryptoMain (hosts the adapter in the sandbox process, port 9100) and, across the process boundary, CryptoClient, '
      'which implements the same Target inside the banking process (remote proxy with 100 ms deadline, circuit breaker and a second validation) so that PaymentService never sees the foreign API.<br>'
      'Green = Adapter participants; white = collaborators.',
      [['PaymentService', 'CryptoPaymentProvider', 'ThirdPartyCryptoApi'],
       ['CryptoClient', 'CryptoGatewayAdapter', 'SimulatedCryptoApi'],
       ['CryptoMain', 'Sanitizer', 'CryptoException']],
      {'CryptoPaymentProvider': 'Target', 'CryptoGatewayAdapter': 'Adapter', 'ThirdPartyCryptoApi': 'Adaptee (untrusted)',
       'SimulatedCryptoApi': 'Adaptee implementation', 'CryptoMain': 'Client (sandbox process)',
       'CryptoClient': 'Client side: remote Target'})

build('pattern-observer', 'observer', 'Observer pattern: security events and the legacy file watcher',
      '<b>Intent here.</b> Components that detect something (a refused command, a changed legacy file) do not know who reacts to it. '
      'Reactions (counting, alerting, auditing, e-mailing) are added by subscribing, and none of them can block or fail the request path.<br>'
      '<b>Security events.</b> Subject = SecurityEventBus (bounded queue, one dispatcher thread, drops and counts when full). Observer = SecurityEventObserver. '
      'ConcreteObserver = MetricsObserver, AlertObserver, AuditObserver. CityMain bridges the gateway\'s RejectionListener hook to bus.publish(), '
      'so the gateway package does not depend on monitoring.<br>'
      '<b>Legacy bonus.</b> Subject = LegacyFileWatcher. Observer = FileEventObserver. ConcreteObserver = ConsoleObserver, EmailObserver, and CoalescingObserver, '
      'a decorator that rate-limits the observer it wraps.<br>Purple = Observer participants; white = collaborators.',
      [['CityMain', 'SecurityEventBus', 'SecurityEventObserver', 'SecurityEvent'],
       ['RejectionListener', 'MetricsObserver', 'AlertObserver', 'AuditObserver'],
       ['LegacyMain', 'LegacyFileWatcher', 'FileEventObserver', 'MetricEmitter'],
       ['ConsoleObserver', 'CoalescingObserver', 'EmailObserver', 'TimestampedExport', 'SmtpClient']],
      {'SecurityEventBus': 'Subject', 'SecurityEventObserver': 'Observer', 'MetricsObserver': 'ConcreteObserver',
       'AlertObserver': 'ConcreteObserver', 'AuditObserver': 'ConcreteObserver', 'LegacyFileWatcher': 'Subject',
       'FileEventObserver': 'Observer', 'ConsoleObserver': 'ConcreteObserver', 'EmailObserver': 'ConcreteObserver',
       'CoalescingObserver': 'ConcreteObserver + decorator'})

build('pattern-template-method', 'template', 'Template Method pattern: SecureCommandProcessor.process()',
      '<b>Intent here.</b> The order of the security checks is fixed once, in a final method, so no listener can skip a check or run one late: '
      'verifyTransportSession (1), strict parse (2), checkRBAC (3), validateNonceAndSignature (4, signature before replay state), executeAndAudit (5). '
      'Every outcome, executed or refused, is audited and answered with a signed receipt.<br>'
      '<b>Roles.</b> AbstractClass = SecureCommandProcessor; template method = process() {final}; primitive operations = allowedPeerCns(), allowedTypes(); '
      'hooks = auditPriority(), idempotencyKey(), hasRecordedOutcome(), answerWithoutActuation(), beforeActuation(), afterActuation(). '
      'ConcreteClass = PaymentCommandProcessor (listener 9443: idempotency per payment id, QUERY_OUTCOME) and '
      'EmergencyCommandProcessor (listener 9444: priority audit, GET_TELEMETRY).<br>'
      'Orange = Template Method participants; white = collaborators.',
      [['SecurityGateway', 'SecureCommandProcessor', 'ReplayGuard', 'AuditLog'],
       ['OutcomeStore', 'PaymentCommandProcessor', 'EmergencyCommandProcessor', 'TelemetryReply', 'RejectionListener']],
      {'SecureCommandProcessor': 'AbstractClass', 'PaymentCommandProcessor': 'ConcreteClass',
       'EmergencyCommandProcessor': 'ConcreteClass'})
