"""diagrams/class.drawio: the complete class diagram (every top-level class of src/tr/smartcity)."""
import sys
from dg import D
import model as M
import edges

OUT, SVG = sys.argv[1], sys.argv[2]
d = D('Class diagram')
G = lambda id, label, rows: M.Grp(d, id, label, rows)
P = lambda id, label, rows, pat: M.Grp(d, id, label, rows, kind='pattern', pat=pat, gap=90, pad=30)

common = G('pkg.common', 'tr.smartcity.common', [
    ['Envelope', 'Receipt', 'CapabilityToken', 'Crypto', 'LineServer', 'LineHandler', 'LineClient'],
    ['KeyRegistry', 'TlsContexts', 'PeerInfo', 'Json', 'JsonException', 'Config']])
gateway = G('pkg.gateway', 'tr.smartcity.gateway', [
    [P('pat.singleton.gw', '<b>SINGLETON pattern</b><br>Singleton = SecurityGateway<br>(one place for token and signature checks)',
       [['SecurityGateway']], 'singleton'), 'ReplayGuard', 'RejectedException', 'Reason'],
    [P('pat.template', '<b>TEMPLATE METHOD pattern</b><br>AbstractClass = SecureCommandProcessor; template method = process() {final}<br>'
       'ConcreteClass = PaymentCommandProcessor, EmergencyCommandProcessor',
       [['SecureCommandProcessor'], ['PaymentCommandProcessor', 'EmergencyCommandProcessor']], 'template'),
     'RejectionListener', 'TelemetryReply']])
city = G('pkg.city', 'tr.smartcity.city', [
    [P('pat.singleton.city', '<b>SINGLETON pattern</b><br>Singleton = CityController<br>(also the Command Receiver)',
       [['CityController']], 'singleton'), 'CityMain', 'OutcomeStore', 'TelemetrySource'],
    [P('pat.command', '<b>COMMAND pattern</b><br>Command = ActuationCommand; ConcreteCommand = the five records below; '
       'Client = CommandFactory<br>Invoker = SecureCommandProcessor (gateway package); Receiver = CityController',
       [['ActuationCommand', 'CommandFactory'],
        ['UnlockChargerCommand', 'OpenTransitGateCommand', 'ThrottleMeterCommand', 'ToggleStreetlightCommand',
         'EmergencyOverrideCommand']], 'command')]])
audit = G('pkg.audit', 'tr.smartcity.audit', [['AuditLog', 'Checkpoint', 'AuditVerifier'], ['WitnessClient', 'WitnessStore']])
banking = G('pkg.banking', 'tr.smartcity.banking', [
    ['BankingMain', 'ApiHandlers', 'RateLimiter', 'TokenBucket'],
    ['AuthService', 'PaymentService', 'BankMetrics', 'PaymentResult', 'Session'],
    ['Db', 'CityLink', 'Reconciler', 'DelinquencyJob', 'PaymentException', 'AuthException']])
crypto = G('pkg.crypto', 'tr.smartcity.crypto', [
    [P('pat.adapter', '<b>ADAPTER pattern</b><br>Target = CryptoPaymentProvider; Adapter = CryptoGatewayAdapter<br>'
       'Adaptee = ThirdPartyCryptoApi (untrusted); Clients = CryptoMain, CryptoClient',
       [['CryptoPaymentProvider', 'ThirdPartyCryptoApi'], ['CryptoGatewayAdapter', 'SimulatedCryptoApi']], 'adapter'),
     'Sanitizer'],
    ['CryptoClient', 'CryptoMain', 'CryptoException']])
emergency = G('pkg.emergency', 'tr.smartcity.emergency', [['EmergencyMain'], ['OfficerAuth', 'OverrideService']])
monitoring = G('pkg.monitoring', 'tr.smartcity.monitoring', [
    [P('pat.observer', '<b>OBSERVER pattern</b><br>Subject = SecurityEventBus; Observer = SecurityEventObserver<br>'
       'ConcreteObserver = MetricsObserver, AuditObserver, AlertObserver',
       [['SecurityEventBus', 'SecurityEventObserver', 'SecurityEvent'],
        ['MetricsObserver', 'AuditObserver', 'AlertObserver']], 'observer')],
    ['MetricEmitter', 'MetricCollector', 'Histogram', 'RateCap', 'MonitorMain']])
gui = G('pkg.gui', 'tr.smartcity.gui', [['DashboardModel', 'Dashboard', 'DashboardDemo'],
                                        ['DashboardPanel', 'ChartPanel', 'AlertTableModel'],
                                        ['Figures', 'ZoneState', 'MetricNames', 'Theme']])
legacy = G('pkg.legacy', 'tr.smartcity.legacy (bonus)', [
    [P('pat.observer.legacy', '<b>OBSERVER pattern (bonus)</b><br>Subject = LegacyFileWatcher; '
       'Observer = FileEventObserver<br>ConcreteObserver = ConsoleObserver, CoalescingObserver, EmailObserver',
       [['LegacyFileWatcher', 'FileEventObserver'], ['ConsoleObserver', 'CoalescingObserver', 'EmailObserver']], 'observer'),
     'TimestampedExport'],
    ['LegacyMain', 'SmtpClient', 'LegacyRecords']])
tools = G('pkg.tools', 'tr.smartcity.tools', [['Provision', 'AttackClient', 'LoadClient', 'RunExperiment'],
                                              ['AvailabilityProbe', 'OfficerOverrideCall', 'TelemetryCall', 'SigBenchmark']])

root = M.Grp(d, 'root', '', [[common], [gateway, city], [banking, emergency, audit], [crypto, monitoring],
                             [gui, legacy], [tools]], kind='root', gap=100, pad=40, head=130)
root.measure()
root.place(0, 0)
missing = [n for n in M.CLS if n not in d.V]
assert not missing, missing

d.v('title', '<b>DigiBank / SmartCity IT-OT bridge: complete UML class diagram</b><br>'
    'Package root tr.smartcity, as built. One container per package; each design pattern is boxed, coloured and labelled '
    'with its roles. Readable page-size views: class-overview.drawio and pattern-*.drawio.',
    'text;html=1;align=left;verticalAlign=top;fontSize=16;strokeColor=none;fillColor=none;whiteSpace=wrap;',
    40, 20, 900, 80)
M.legend(d, 980, 10)

edges.add(d, dict(GEN=M.GEN, REAL=M.REAL, ASSOC=M.ASSOC, DEP=M.DEP, REMOTE=M.REMOTE, AGGR=M.AGGR, COMP=M.COMP))
d.write(OUT, SVG)
