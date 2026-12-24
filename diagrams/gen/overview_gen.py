"""diagrams/class-overview.drawio: packages with their pattern participants and main classes, package dependencies."""
import sys
from dg import D, up
import model as M

OUT, SVG = sys.argv[1], sys.argv[2]
d = D('Class overview')
d.centerbias = 0.02

PK = {  # package -> (grid col, grid row, rows of classes)
    'tools': (0, 0, [['AttackClient', 'LoadClient'], ['AvailabilityProbe', 'Provision']]),
    'gui': (1, 0, [['Dashboard', 'DashboardModel'], ['DashboardPanel', 'ChartPanel']]),
    'legacy': (2, 0, [['LegacyFileWatcher', 'FileEventObserver'], ['EmailObserver', 'CoalescingObserver']]),
    'banking': (0, 1, [['ApiHandlers', 'RateLimiter'], ['PaymentService', 'Reconciler'], ['CityLink', 'DelinquencyJob']]),
    'monitoring': (1, 1, [['SecurityEventBus', 'SecurityEventObserver'], ['MetricsObserver', 'AlertObserver'],
                          ['AuditObserver', 'MetricEmitter'], ['MetricCollector', 'MonitorMain']]),
    'emergency': (2, 1, [['EmergencyMain'], ['OfficerAuth', 'OverrideService']]),
    'crypto': (0, 2, [['CryptoPaymentProvider', 'ThirdPartyCryptoApi'], ['CryptoGatewayAdapter', 'CryptoClient']]),
    'gateway': (1, 2, [['SecurityGateway', 'ReplayGuard'], ['SecureCommandProcessor'],
                       ['PaymentCommandProcessor', 'EmergencyCommandProcessor']]),
    'city': (2, 2, [['CityController', 'CityMain'], ['ActuationCommand', 'CommandFactory'],
                    ['UnlockChargerCommand', 'OpenTransitGateCommand'], ['ThrottleMeterCommand', 'ToggleStreetlightCommand'],
                    ['EmergencyOverrideCommand', 'OutcomeStore']]),
    'audit': (0, 3, [['AuditLog', 'Checkpoint'], ['WitnessClient', 'WitnessStore']]),
    'common': (1, 3, [['Envelope', 'Receipt', 'CapabilityToken'], ['LineServer', 'LineClient', 'Crypto']]),
}
SHORT = {'Template Method: AbstractClass': 'Template Method: AbstractClass', }
for c in M.CLS.values():   # one role line per box keeps the overview compact
    c['stereo'] = [s.replace(' {abstract}', '') for s in c['stereo'] if s not in ('«record»',)][:2]

sizes = {}
for pk, (col, row, rows) in PK.items():
    rw = [sum(M.csize(n, True)[0] for n in r) + 30 * (len(r) - 1) for r in rows]
    rh = [max(M.csize(n, True)[1] for n in r) for r in rows]
    sizes[pk] = (up(max(rw) + 60), up(50 + sum(rh) + 20 * (len(rows) - 1) + 30), rh)
colw = [max(sizes[p][0] for p in PK if PK[p][0] == c) for c in range(3)]
rowh = [max(sizes[p][1] for p in PK if PK[p][1] == r) for r in range(4)]
GAPX, GAPY, X0, Y0 = 200, 140, 60, 160
for pk, (col, row, rows) in PK.items():
    x = X0 + sum(colw[:col]) + GAPX * col
    y = Y0 + sum(rowh[:row]) + GAPY * row
    w, h, rh = sizes[pk]
    if pk == 'common':
        w = max(w, colw[1] + GAPX + colw[2])
    label = 'tr.smartcity.' + pk + (' (bonus)' if pk == 'legacy' else '')
    d.v('pkg.' + pk, label,
        'shape=folder;fontStyle=1;tabWidth=%d;tabHeight=26;tabPosition=left;html=1;whiteSpace=wrap;verticalAlign=top;'
        'align=left;spacingLeft=10;spacingTop=2;fontSize=13;container=1;collapsible=0;recursiveResize=0;'
        'fillColor=#F8F9FA;strokeColor=#5F6B7A;' % up(len(label) * 7.6 + 30), x, y, w, h)
    cy = y + 50
    for r, hgt in zip(rows, rh):
        cx = x + 30
        for n in r:
            cw, ch = M.csize(n, True)[:2]
            fill, stroke, _ = M.COL[M.CLS[n]['pat']]
            c = M.CLS[n]
            lab = ''.join('<i>%s</i><br>' % s for s in c['stereo']) + '<b>%s</b>' % n
            d.v(n, lab, 'rounded=0;whiteSpace=wrap;html=1;fontSize=12;fillColor=%s;strokeColor=%s;' % (fill, stroke),
                cx, cy, cw, ch, parent='pkg.' + pk, kind='child', obst=False)
            cx += cw + 30
        cy += hgt + 20

d.v('title', '<b>DigiBank / SmartCity IT-OT bridge: class overview</b><br>'
    'Packages with their design-pattern participants and main classes only; members are in class.drawio and pattern-*.drawio.',
    'text;html=1;align=left;verticalAlign=top;fontSize=16;strokeColor=none;fillColor=none;whiteSpace=wrap;', 40, 20, 760, 70)
M.legend(d, 820, 10, 1280,
         'Dashed black arrow: compile-time package dependency (taken from the import statements).<br>'
         'Red dashed arrow «remote»: run-time call across a process and zone boundary.<br>'
         'Every package except gui and legacy also depends on tr.smartcity.common (not drawn).')

DEP = M.DEP + 'strokeWidth=1.5;'
for s, t in (('banking', 'crypto'), ('banking', 'monitoring'), ('city', 'gateway'), ('gateway', 'city'), ('city', 'audit'),
             ('city', 'monitoring'), ('gateway', 'audit'), ('crypto', 'monitoring'), ('emergency', 'gateway'),
             ('emergency', 'monitoring'), ('gui', 'monitoring'), ('monitoring', 'gui'), ('monitoring', 'audit'),
             ('monitoring', 'gateway'), ('monitoring', 'tools'), ('tools', 'monitoring'), ('tools', 'banking'),
             ('tools', 'gateway'), ('tools', 'audit')):
    d.e('pkg.' + s, 'pkg.' + t, DEP)
REM = M.REMOTE + 'strokeWidth=2;'
d.e('pkg.banking', 'pkg.gateway', REM, '«remote» signed Envelope<br>mTLS 9443 (city process)', fs=10)
d.e('pkg.emergency', 'pkg.gateway', REM, '«remote» signed Envelope<br>mTLS 9444 (city process)', fs=10)
d.e('pkg.banking', 'pkg.crypto', REM, '«remote» QUOTE / SETTLE<br>TLS 9100', fs=10)
d.e('pkg.audit', 'pkg.monitoring', REM, '«remote» checkpoints<br>mTLS 9701', fs=10)
d.write(OUT, SVG)
