import sys
from dg import D

OUT, SVG = sys.argv[1], sys.argv[2]
d = D('Use case diagram')
d.maxwalk = 2

EP = [(0.5, 0, 3), (0.5, 1, 1), (0, 0.5, 2), (1, 0.5, 0)]
UW, UH = 260, 60
COLX = {'A': 300, 'B': 700, 'C': 1100, 'D': 1500}
Y0, PITCH = 170, 120

STY = {
    'uc': 'ellipse;whiteSpace=wrap;html=1;fontSize=11;fillColor=#DAE8FC;strokeColor=#6C8EBF;',
    'sys': 'ellipse;whiteSpace=wrap;html=1;fontSize=11;fillColor=#FFFFFF;strokeColor=#333333;',
    'def': 'ellipse;whiteSpace=wrap;html=1;fontSize=11;fillColor=#D5E8D4;strokeColor=#82B366;',
    'mis': 'ellipse;whiteSpace=wrap;html=1;fontSize=11;fillColor=#4D4D4D;strokeColor=#B85450;strokeWidth=2;fontColor=#FFFFFF;',
}


def uc(id, col, row, label, kind):
    d.v(id, label, STY[kind], COLX[col], Y0 + int(row * PITCH), UW, UH, shape='ellipse', ports=EP, parent='system')


def actor(id, label, x, y, color='#000000'):
    d.v(id, label, 'shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;'
        'fontSize=12;fontStyle=1;strokeColor=%s;fontColor=%s;' % (color, color), x, y, 40, 80, shape='actor',
        ports=[(0, 0.5, 2), (1, 0.5, 0), (0.5, 0, 3)])
    lines = label.split('<br>')
    w = int(max(len(l) for l in lines) * 7.5 // 20 * 20 + 40)
    d.obstacle(x + 20 - w // 2, y + 90, w, 16 * len(lines))


# system boundary
d.v('system', '<b>SmartCity IT/OT bridge (DigiBank, crypto sandbox, CityController, emergency service, monitor)</b>',
    'rounded=0;whiteSpace=wrap;html=1;verticalAlign=top;align=center;fontSize=14;fillColor=none;strokeColor=#333333;'
    'strokeWidth=2;container=1;collapsible=0;dropTarget=0;', 240, 110, 1580, 1460, obst=False, kind='container')
d.obstacle(500, 110, 1060, 20)
for col, title in (('A', 'Actor goals'), ('B', 'System functions'), ('C', 'Defending use cases'), ('D', 'Misuse cases')):
    d.v('head' + col, '<b>%s</b>' % title, 'text;html=1;align=center;verticalAlign=middle;fontSize=12;strokeColor=none;'
        'fillColor=none;fontColor=#555555;', COLX[col], 140, UW, 20, obst=True, parent='system')

# column A: actor goals
uc('A1', 'A', 0, 'Log in<br>(password, 15 min session token)', 'uc')
uc('A5', 'A', 1, 'View balance, history<br>and payment status', 'uc')
uc('A2', 'A', 2, 'Pay EV charging<br>(unlocks charger)', 'uc')
uc('A3', 'A', 3, 'Buy transit pass<br>(opens transit gate)', 'uc')
uc('A4', 'A', 4, 'Pay utility bill', 'uc')
uc('A6', 'A', 5, 'View payments made on<br>assigned merchant targets', 'uc')
uc('A7', 'A', 7, 'Authenticate as<br>safety officer (mTLS + password)', 'uc')
uc('A8', 'A', 8, 'Issue Emergency Override<br>(priority channel)', 'uc')
uc('A9', 'A', 9, 'Toggle streetlight', 'uc')
# column B: system functions
uc('B3', 'B', 0, 'Quote and settle payment in<br>cryptocurrency (asset, txRef)', 'sys')
uc('B2', 'B', 2, 'Process payment<br>(reserve, send, commit or release)', 'sys')
uc('B6', 'B', 3, 'Reconcile payment outcome<br>(QUERY_OUTCOME)', 'sys')
uc('B7', 'B', 4, 'Throttle smart meter of<br>delinquent account (scheduled)', 'sys')
uc('B4', 'B', 5.5, 'Issue signed actuation command<br>(Ed25519 envelope + capability token)', 'sys')
uc('B5', 'B', 7, 'Verify and execute command<br>(4-stage template, actuate device)', 'sys')
uc('B8', 'B', 8, 'Read grid telemetry<br>(signed readings)', 'sys')
uc('B9', 'B', 9, 'Show live metrics, availability<br>and intrusion alerts (dashboard)', 'sys')
uc('B11', 'B', 11, 'Acknowledge a witness<br>conflict (--ack-conflicts)', 'sys')
uc('B10', 'B', 10, 'Email time-stamped export of<br>legacy BANKA.TXT (bonus)', 'sys')
# column C: defences
uc('D5', 'C', 0, 'Sanitise input and use<br>parameterised SQL', 'def')
uc('D8', 'C', 1, 'Check session token<br>and Origin header', 'def')
uc('D1', 'C', 2, 'Rate-limit and shed public load<br>(token bucket, SYN cookies, 429/503)', 'def')
uc('D6', 'C', 3.5, 'Sandbox crypto adapter<br>(no route, key or token to OT)', 'def')
uc('D3', 'C', 5, 'Check RBAC and<br>capability-token scope', 'def')
uc('D4', 'C', 6.5, 'Validate nonce, sequence,<br>time window and signature', 'def')
uc('D7', 'C', 8, 'Record tamper-evident audit<br>trail and witness checkpoints', 'def')
uc('D9', 'C', 9, 'Authenticate metric datagrams<br>(HMAC, source address, counter)', 'def')
uc('D2', 'C', 10, 'Isolate priority channel<br>(own listener, pool, queue, QoS band)', 'def')
# column D: misuse cases
uc('M5', 'D', 0, 'Inject SQL or<br>shell commands', 'mis')
uc('M1', 'D', 2, 'Flood the payment portal<br>(SYN / HTTP flood)', 'mis')
uc('M6', 'D', 3.5, 'Compromise the<br>crypto adapter', 'mis')
uc('M4', 'D', 5, 'Escalate privilege<br>(confused deputy via the bank)', 'mis')
uc('M2', 'D', 6.5, 'Replay a captured<br>command', 'mis')
uc('M3', 'D', 8, 'Forge an actuation<br>command', 'mis')
uc('M7', 'D', 9, 'Forge metric or<br>alert datagrams', 'mis')
uc('M8', 'D', 10, 'Rewrite or truncate<br>the audit log', 'mis')

# actors
actor('Resident', 'Resident', 80, 370)
actor('Merchant', 'Merchant', 80, 760)
actor('Officer', 'Safety Officer', 80, 1100)
actor('Operator', 'Operator<br>(monitor console)', 400, 1640)
actor('DigiBank', 'DigiBank<br>(BankingService)', 620, 1640)
actor('CryptoGateway', 'CryptoGateway', 1020, 1640)
actor('CityController', 'CityController', 1380, 1640)
actor('Attacker', 'Attacker<br>(Kali, WAN side)', 1920, 740, '#B85450')

d.v('title', '<b>DigiBank / SmartCity IT-OT bridge: UML use case diagram with misuse cases</b>',
    'text;html=1;align=left;verticalAlign=middle;fontSize=16;strokeColor=none;fillColor=none;', 40, 30, 800, 40)
d.v('legend', '<b>Legend</b><br>Blue: actor goal. White: system function. Green: defending use case. '
    'Dark with red border: misuse case (Attacker).<br>Solid line: association. Dashed black: «include» / «extend». '
    'Dashed red «threatens»: misuse case attacks a use case. Dashed green «mitigates»: defence counters a misuse case.',
    'rounded=0;whiteSpace=wrap;html=1;align=left;verticalAlign=middle;spacingLeft=8;fontSize=11;fillColor=#FFFFFF;'
    'strokeColor=#5F6B7A;', 880, 20, 940, 60)

ASSOC = 'endArrow=none;strokeColor=#000000;'
INC = 'endArrow=open;endSize=8;dashed=1;strokeColor=#000000;'
THR = 'endArrow=open;endSize=8;dashed=1;strokeColor=#B85450;fontColor=#B85450;strokeWidth=1.5;'
MIT = 'endArrow=open;endSize=8;dashed=1;strokeColor=#2D7D32;fontColor=#2D7D32;strokeWidth=1.5;'
ATT = 'endArrow=none;strokeColor=#B85450;strokeWidth=1.5;'


def assoc(a, ucs, st=ASSOC):
    for u in ucs:
        d.e(a, u, st, group=('assoc', a))


def inc(a, b, label='«include»'):
    d.e(a, b, INC, label, group=('inc', b) if label == '«include»' else None, fs=9)


assoc('Resident', ['A1', 'A5', 'A2', 'A3', 'A4'])
assoc('Merchant', ['A1', 'A6'])
assoc('Officer', ['A7', 'A8', 'A9'])
assoc('Attacker', ['M5', 'M1', 'M6', 'M4', 'M2', 'M3', 'M7', 'M8'], ATT)
assoc('Operator', ['B9', 'B11'])
for a in ('A2', 'A3', 'A4'):  # A6 only reads: a merchant cannot submit a payment (403)
    inc(a, 'B2')
inc('B3', 'B2', '«extend»')
inc('B6', 'B2', '«extend»')
inc('B2', 'B4')
inc('B7', 'B4')
inc('A8', 'B4')
inc('A9', 'B4')
inc('A8', 'A7')
inc('B4', 'B5')
inc('B5', 'D3')
inc('B5', 'D4')
inc('B5', 'D7')
inc('A1', 'D5')
inc('A5', 'D8')
inc('B9', 'D9')
inc('B11', 'D7', '«extend»')
assoc('DigiBank', ['B2', 'B6', 'B7', 'B4', 'B10'])
assoc('CryptoGateway', ['B3'])
assoc('CityController', ['B5', 'B8', 'D7'])
# threatens (misuse case -> use case it attacks)
for m, u in (('M5', 'A1'), ('M5', 'B2'), ('M1', 'B2'), ('M1', 'A8'), ('M6', 'B3'), ('M6', 'B5'), ('M4', 'A8'),
             ('M2', 'B5'), ('M3', 'B5'), ('M7', 'B9'), ('M8', 'D7')):
    d.e(m, u, THR, '«threatens»', group=('thr', m), fs=9)
# mitigates (defending use case -> misuse case)
for df, m in (('D5', 'M5'), ('D8', 'M4'), ('D1', 'M1'), ('D2', 'M1'), ('D6', 'M6'), ('D3', 'M4'), ('D3', 'M6'),
              ('D4', 'M2'), ('D4', 'M3'), ('D9', 'M7'), ('D7', 'M8')):
    d.e(df, m, MIT, '«mitigates»', group=('mit', m), fs=9)

d.write(OUT, SVG)
