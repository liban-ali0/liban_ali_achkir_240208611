"""Relationships between the classes of model.py: (source, target, kind, label)."""
INH = [  # realisation / generalisation: (children, parent, kind)
    (['UnlockChargerCommand', 'OpenTransitGateCommand', 'ThrottleMeterCommand', 'ToggleStreetlightCommand',
      'EmergencyOverrideCommand'], 'ActuationCommand', 'REAL'),
    (['PaymentCommandProcessor', 'EmergencyCommandProcessor'], 'SecureCommandProcessor', 'GEN'),
    (['CryptoGatewayAdapter', 'CryptoClient'], 'CryptoPaymentProvider', 'REAL'),
    (['SimulatedCryptoApi'], 'ThirdPartyCryptoApi', 'REAL'),
    (['MetricsObserver', 'AuditObserver', 'AlertObserver'], 'SecurityEventObserver', 'REAL'),
    (['EmailObserver', 'ConsoleObserver', 'CoalescingObserver'], 'FileEventObserver', 'REAL'),
    (['MonitorMain', 'DashboardDemo'], 'DashboardModel', 'REAL'),
]
REL = [
    # patterns
    ('CryptoGatewayAdapter', 'ThirdPartyCryptoApi', 'ASSOC', 'adaptee'),
    ('CryptoGatewayAdapter', 'Sanitizer', 'DEP', 'validates'),
    ('CryptoMain', 'CryptoGatewayAdapter', 'ASSOC', 'hosts'),
    ('CryptoClient', 'Sanitizer', 'DEP', 're-validates'),
    ('CryptoClient', 'CryptoMain', 'REMOTE', '«remote»<br>TLS 9100'),
    ('SecurityEventBus', 'SecurityEventObserver', 'AGGR', '0..*'),
    ('SecurityEventBus', 'SecurityEvent', 'DEP', 'publishes'),
    ('LegacyFileWatcher', 'FileEventObserver', 'AGGR', '0..*'),
    ('CoalescingObserver', 'FileEventObserver', 'ASSOC', 'delegate'),
    ('CommandFactory', 'ActuationCommand', 'DEP', '«create»'),
    ('ActuationCommand', 'CityController', 'DEP', 'receiver'),
    ('SecureCommandProcessor', 'ActuationCommand', 'ASSOC', 'invokes execute()'),
    ('SecureCommandProcessor', 'CommandFactory', 'DEP', 'from(Envelope)'),
    ('SecureCommandProcessor', 'SecurityGateway', 'DEP', 'checkToken,<br>checkSignature'),
    ('SecureCommandProcessor', 'ReplayGuard', 'ASSOC', 'accept()'),
    ('SecureCommandProcessor', 'RejectedException', 'DEP', '«catch»'),
    ('SecureCommandProcessor', 'RejectionListener', 'ASSOC', 'listener'),
    ('RejectedException', 'Reason', 'ASSOC', ''),
    ('PaymentCommandProcessor', 'OutcomeStore', 'ASSOC', 'idempotency'),
    ('EmergencyCommandProcessor', 'TelemetryReply', 'DEP', '«create»'),
    ('SecureCommandProcessor', 'AuditLog', 'ASSOC', 'append()'),
    ('SecureCommandProcessor', 'Receipt', 'DEP', '«create»'),
    ('SecurityGateway', 'CapabilityToken', 'DEP', 'verify, permits'),
    ('SecurityGateway', 'KeyRegistry', 'ASSOC', ''),
    ('CommandFactory', 'Envelope', 'DEP', ''),
    # city wiring
    ('CityMain', 'LineServer', 'ASSOC', '2 (normal,<br>priority)'),
    ('CityMain', 'SecureCommandProcessor', 'ASSOC', '2 (one per<br>listener)'),
    ('CityMain', 'AuditLog', 'ASSOC', ''),
    ('CityMain', 'RejectionListener', 'REAL', 'bridge'),
    ('CityMain', 'SecurityEventBus', 'ASSOC', 'publish(rejected)'),
    ('CityController', 'TelemetrySource', 'COMP', ''),
    ('LineServer', 'LineHandler', 'ASSOC', ''),
    # audit
    ('AuditLog', 'Checkpoint', 'DEP', '«create»'),
    ('AuditLog', 'WitnessClient', 'ASSOC', 'sink'),
    ('WitnessClient', 'WitnessStore', 'REMOTE', '«remote»<br>mTLS 9701'),
    ('AuditVerifier', 'Checkpoint', 'DEP', ''),
    # banking
    ('BankingMain', 'ApiHandlers', 'ASSOC', ''),
    ('ApiHandlers', 'RateLimiter', 'ASSOC', ''),
    ('RateLimiter', 'TokenBucket', 'AGGR', 'per IP'),
    ('ApiHandlers', 'AuthService', 'ASSOC', ''),
    ('ApiHandlers', 'PaymentService', 'ASSOC', ''),
    ('AuthService', 'Db', 'ASSOC', ''),
    ('PaymentService', 'Db', 'ASSOC', ''),
    ('PaymentService', 'CityLink', 'ASSOC', 'banking-payments'),
    ('PaymentService', 'BankMetrics', 'ASSOC', ''),
    ('Reconciler', 'CityLink', 'ASSOC', ''),
    ('Reconciler', 'PaymentService', 'ASSOC', ''),
    ('DelinquencyJob', 'CityLink', 'ASSOC', 'banking-delinquency'),
    ('CityLink', 'PaymentCommandProcessor', 'REMOTE', '«remote» signed<br>Envelope, mTLS 9443'),
    ('PaymentService', 'CryptoPaymentProvider', 'ASSOC', 'method = CRYPTO'),
    ('BankMetrics', 'MetricEmitter', 'DEP', 'of(emitter)'),
    # emergency
    ('EmergencyMain', 'OfficerAuth', 'ASSOC', ''),
    ('EmergencyMain', 'OverrideService', 'ASSOC', ''),
    ('OverrideService', 'EmergencyCommandProcessor', 'REMOTE', '«remote» signed<br>Envelope, mTLS 9444'),
    # monitoring / gui
    ('AuditObserver', 'AuditLog', 'ASSOC', ''),
    ('AlertObserver', 'MetricEmitter', 'ASSOC', ''),
    ('MetricsObserver', 'MetricEmitter', 'ASSOC', ''),
    ('MetricEmitter', 'MetricCollector', 'REMOTE', '«remote»<br>UDP 9700'),
    ('MetricCollector', 'RateCap', 'ASSOC', ''),
    ('MetricEmitter', 'Histogram', 'ASSOC', ''),
    ('MonitorMain', 'MetricCollector', 'ASSOC', ''),
    ('MonitorMain', 'WitnessStore', 'ASSOC', ''),
    ('MonitorMain', 'Dashboard', 'ASSOC', ''),
    ('MonitorMain', 'AvailabilityProbe', 'ASSOC', 'telemetry probe'),
    ('Dashboard', 'DashboardModel', 'ASSOC', 'polls 1 s'),
    ('Dashboard', 'DashboardPanel', 'COMP', ''),
    ('DashboardPanel', 'ChartPanel', 'COMP', '2'),
    ('DashboardPanel', 'AlertTableModel', 'COMP', ''),
    ('DashboardPanel', 'Figures', 'DEP', ''),
    ('DashboardPanel', 'ZoneState', 'DEP', ''),
    # legacy
    ('LegacyMain', 'LegacyFileWatcher', 'ASSOC', ''),
    ('LegacyMain', 'SmtpClient', 'ASSOC', 'transport'),
    ('EmailObserver', 'TimestampedExport', 'ASSOC', ''),
    ('EmailObserver', 'LegacyRecords', 'DEP', ''),
    # tools
    ('AvailabilityProbe', 'OfficerOverrideCall', 'DEP', 'call'),
    ('AvailabilityProbe', 'TelemetryCall', 'DEP', 'call'),
    ('RunExperiment', 'LoadClient', 'DEP', ''),
    ('RunExperiment', 'AvailabilityProbe', 'DEP', ''),
]


def add(d, styles, present=None, skip=()):
    """Adds every relationship whose two ends are in `present` (default: all vertices of d)."""
    has = (lambda n: n in d.V) if present is None else (lambda n: n in present)
    for children, parent, kind in INH:
        for c in children:
            if has(c) and has(parent) and (c, parent) not in skip:
                d.e(c, parent, styles[kind], group=('inh', parent))
    for s, t, kind, label in REL:
        if has(s) and has(t) and (s, t) not in skip:
            d.e(s, t, styles[kind], label)
