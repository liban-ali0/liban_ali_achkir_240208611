import sys
from dg import D

OUT, SVG = sys.argv[1], sys.argv[2]
d = D('Deployment diagram')
d.centerbias = 0.06

NODE = ('shape=cube;whiteSpace=wrap;html=1;boundedLbl=1;backgroundOutline=1;darkOpacity=0.05;darkOpacity2=0.1;size=10;'
        'verticalAlign=top;align=left;spacingLeft=8;spacingTop=2;fontSize=12;container=1;collapsible=0;'
        'recursiveResize=0;fillColor=%s;strokeColor=%s;')
ART = ('rounded=0;whiteSpace=wrap;html=1;align=left;verticalAlign=top;spacingLeft=6;spacingTop=2;fontSize=11;'
       'fillColor=#FFFFFF;strokeColor=#333333;')


def node(id, x, y, w, h, title, body, fill, stroke):
    # container=1 is not set on purpose for routing: the node is the obstacle and the edge endpoint
    d.v(id, title, NODE % (fill, stroke), x, y, w, h, shape='rect')
    d.v(id + '.proc', body, ART, x + 20, y + 60, w - 40, h - 80, parent=id, kind='child', obst=False)


node('wan', 220, 120, 460, 200,
     '<b>«device» WAN / public network</b><br>host bridge sc-wan, 10.50.0.0/24 (untrusted); router 10.50.0.1',
     '<b>Resident / merchant client</b> (browser, LoadClient; host end 10.50.0.254): HTTPS to 8443<br>'
     '<b>Kali Linux VM</b> 10.50.0.50 (attacker): nmap, hping3 SYN flood, Locust HTTP flood, Burp; NIC bridged to sc-wan; '
     'nftables-host-guard keeps it off the host<br>Only banking:8443 is reachable from here.', '#F5F5F5', '#666666')
node('dmz', 220, 520, 460, 240,
     '<b>«device» DMZ / IT zone</b><br>netns sc-dmz, VLAN 10, 10.50.10.0/24',
     '<b>«executionEnvironment» JVM: banking</b><br>OS user sc-banking; 10.50.10.2 (dev 127.0.10.1)<br>'
     'listens: <b>8443 HTTPS</b> (public)<br>H2 database; keys banking-payments, banking-delinquency<br>'
     'intake pool, RateLimiter, bounded worker queue, Reconciler, DelinquencyJob, CryptoClient (100 ms, breaker)', '#DAE8FC', '#6C8EBF')
node('sandbox', 220, 1000, 460, 240,
     '<b>«device» Sandbox zone</b><br>netns sc-sandbox, VLAN 30, 10.50.30.0/24',
     '<b>«executionEnvironment» JVM: crypto</b><br>OS user sc-crypto, MemoryMax=256M; '
     '10.50.30.2 (dev 127.0.30.1)<br>listens: <b>9100 TLS</b> (allowed CN banking)<br>CryptoGatewayAdapter over the '
     'untrusted provider<br><b>no signing key, no capability token, no client certificate accepted by city</b>',
     '#D5E8D4', '#82B366')
node('router', 1040, 540, 440, 290,
     '<b>«device» Router / firewall</b><br>netns sc-router (Packet Tracer: edge router + firewall + L3 switch)',
     '<b>nftables</b>: default drop in forward; one accept rule per allowed flow<br>'
     'anti-spoofing per interface, fragments and bogus TCP flags dropped<br>'
     'WAN to 8443: 10 new connections/s and 20 concurrent per source, 300/s in total, SYN cookies<br>'
     '<b>tc</b> htb shaper + strict prio: band 0 = 9444, 9543; band 1 = 9443; band 2 = rest<br>'
     'baseline profile: same flow table, without the limits and priorities<br>'
     'one veth link per zone, router address .1 (grey lines)', '#FFF2CC', '#D6B656')
node('officer', 1840, 100, 460, 180,
     '<b>«device» Officer / probe station (Safety LAN)</b><br>10.50.20.9, second address in sc-safety; OS user sc-probe',
     'client certificate <b>officer-01</b> + officer password<br>requests: LOGIN, OVERRIDE, STREETLIGHT, LOGOUT<br>'
     'also runs AvailabilityProbe (OfficerOverrideCall): 10 Hz, 250 ms deadline',
     '#F5F5F5', '#666666')
node('safety', 1840, 480, 460, 220,
     '<b>«device» Safety zone</b><br>netns sc-safety, VLAN 20, 10.50.20.0/24',
     '<b>«executionEnvironment» JVM: emergency</b><br>OS user sc-emergency; 10.50.20.2 (dev 127.0.20.1)<br>'
     'listens: <b>9543 mTLS</b> (allowed CN officer-01, peer 10.50.20.9)<br>key emergency: EMERGENCY_OVERRIDE, TOGGLE_STREETLIGHT',
     '#FFE6CC', '#D79B00')
node('ot', 1840, 960, 460, 280,
     '<b>«device» OT zone (restricted)</b><br>netns sc-ot, VLAN 40, 10.50.40.0/24',
     '<b>«executionEnvironment» JVM: city</b><br>OS user sc-city; 10.50.40.2 (dev 127.0.40.1)<br>'
     'listens: <b>9443 mTLS</b> normal (allowed CN banking)<br>'
     'listens: <b>9444 mTLS</b> priority (allowed CN emergency, monitor)<br>'
     'CityController, SecurityGateway, simulated actuators, grid telemetry<br>'
     'hash-chained audit log (chattr +a); holds public keys only', '#F8CECC', '#B85450')
node('mgmt', 1030, 1400, 460, 260,
     '<b>«device» Management zone</b><br>netns sc-mgmt, VLAN 50, 10.50.50.0/24',
     '<b>«executionEnvironment» JVM: monitor</b><br>OS user sc-monitor; 10.50.50.2 (dev 127.0.50.1)<br>'
     'listens: <b>9700 UDP</b> metrics and alerts (HMAC-SHA256 per process)<br>'
     'listens: <b>9701 TLS</b> signed audit checkpoints (allowed CN city)<br>'
     'MetricCollector, audit witness (WitnessStore, conflicts.log), telemetry probe (TelemetryCall), Swing dashboard, metrics.csv', '#E1D5E7', '#9673A6')

d.v('title', '<b>DigiBank / SmartCity IT-OT bridge: UML deployment diagram (netns profile; dev addresses shown per process)</b>',
    'text;html=1;align=left;verticalAlign=middle;fontSize=16;strokeColor=none;fillColor=none;', 40, 20, 1100, 40)
d.v('legend', '<b>Legend and rules</b><br>'
    'Blue solid arrow: allowed TCP flow (TLS 1.3), label = destination port, protocol, payload. '
    'Orange thick arrow: priority flow (QoS band 0). Purple dashed arrow: UDP metric datagrams.<br>'
    'Grey thick line: veth link zone to router (every inter-zone flow physically crosses the router). '
    'Red dashed line with a cross: flow that is explicitly denied. Black dotted: outside the bridge (bonus).<br>'
    'Everything not drawn as an arrow is dropped at the router and refused by the receiver '
    '(peer allowlist, client-certificate CN).',
    'rounded=0;whiteSpace=wrap;html=1;align=left;verticalAlign=middle;spacingLeft=8;fontSize=11;fillColor=#FFFFFF;'
    'strokeColor=#5F6B7A;', 800, 100, 920, 130)
d.v('note.deny', '<b>No Sandbox to OT flow.</b><br>crypto has no permitted route to city (9443, 9444), to emergency (9543) '
    'or to monitor:9701. Its only outbound flow is 9700/udp metrics, accepted for crypto.* names only and shown as untrusted.<br>'
    'Checked by verify-isolation.sh: TCP connects from sc-sandbox time out.',
    'shape=note;whiteSpace=wrap;html=1;backgroundOutline=1;size=14;align=left;verticalAlign=top;spacingLeft=6;'
    'spacingTop=2;fontSize=11;fillColor=#FFF5F5;strokeColor=#B85450;fontColor=#7A1F1A;', 220, 1420, 460, 150)

node('legacyvm', 220, 1760, 460, 180,
     '<b>«device» Legacy DigiBank host (bonus)</b><br>isolated Windows VM or Wine prefix, no network',
     '<b>digibank.exe</b> (2005 Free Pascal console program, not modified)<br>writes customer records to <b>C:\\BANKA.TXT</b><br>'
     'the watcher reads this folder and never follows links', '#F5F5F5', '#666666')
node('watcher', 1030, 1760, 460, 180,
     '<b>«device» Watcher host (bonus)</b><br>student workstation, outside the five zones',
     '<b>«executionEnvironment» JVM: LegacyMain</b><br>LegacyFileWatcher (Subject) notifies ConsoleObserver and '
     'CoalescingObserver + EmailObserver; TimestampedExport writes BANKA_yyyyMMdd_HHmmss.txt (rw-------)<br>'
     'SMTP credentials from environment variables only', '#E1D5E7', '#9673A6')
node('mail', 1840, 1760, 460, 180,
     '<b>«device» Mail provider</b><br>external SMTP server',
     'receives the message with the time-stamped export as attachment;<br>delivers it to MAIL_TO (the student\'s own mailbox)',
     '#F5F5F5', '#666666')
EXT = 'endArrow=block;endFill=1;dashed=1;dashPattern=1 3;strokeColor=#333333;fontColor=#333333;strokeWidth=1.5;'
PHY = 'endArrow=none;strokeColor=#9E9E9E;strokeWidth=3;'
TCP = 'endArrow=block;endFill=1;strokeColor=#1F5FA8;fontColor=#1F5FA8;strokeWidth=1.5;'
PRI = 'endArrow=block;endFill=1;strokeColor=#D77A00;fontColor=#9A5700;strokeWidth=3;'
UDP = 'endArrow=open;endSize=8;dashed=1;strokeColor=#7B4FA3;fontColor=#7B4FA3;strokeWidth=1.5;'
DENY = 'endArrow=cross;endSize=12;startArrow=none;dashed=1;dashPattern=4 4;strokeColor=#CC0000;fontColor=#CC0000;strokeWidth=2.5;'

# logical flows (spec 5.1 flow table), routed first so they get the direct lanes
d.e('wan', 'dmz', TCP, '<b>8443/tcp HTTPS</b> (TLS 1.3)<br>resident and merchant API:<br>login, pay, balance, history (JSON)', fs=11)
d.e('dmz', 'sandbox', TCP, '<b>9100/tcp TLS</b><br>QUOTE / SETTLE requests<br>(replies re-validated by banking)', fs=11)
d.e('officer', 'safety', PRI, '<b>9543/tcp mTLS</b> (inside the Safety LAN)<br>officer requests and availability probe:<br>LOGIN, OVERRIDE, STREETLIGHT', fs=11)
d.e('safety', 'ot', PRI, '<b>9444/tcp mTLS</b> (priority)<br>signed Emergency Override and<br>streetlight commands (Ed25519 envelope)', fs=11)
d.e('dmz', 'ot', TCP, '<b>9443/tcp mTLS</b><br>signed actuation commands (Ed25519 envelope<br>+ capability token), QUERY_OUTCOME; signed receipts back', fs=11)
d.e('mgmt', 'ot', PRI, '<b>9444/tcp mTLS</b> (priority)<br>telemetry reads: GET_TELEMETRY,<br>signed meter readings back', fs=11)
d.e('ot', 'mgmt', TCP, '<b>9701/tcp TLS</b><br>signed audit checkpoints<br>{idx, headHash, ts, sig}', fs=11)
d.e('sandbox', 'ot', DENY, '<b>DENIED: no Sandbox to OT flow</b><br>default drop at router; no key, token<br>or accepted certificate', fs=11)
d.e('dmz', 'mgmt', UDP, '<b>9700/udp</b><br>metric and alert datagrams (HMAC)', fs=11)
d.e('sandbox', 'mgmt', UDP, '<b>9700/udp</b> metrics only<br>(crypto.* names, untrusted)', fs=11)
d.e('safety', 'mgmt', UDP, '<b>9700/udp</b><br>metric and alert datagrams (HMAC)', fs=11)
d.e('ot', 'mgmt', UDP, '<b>9700/udp</b><br>metric and alert datagrams (HMAC)', fs=11)
d.e('officer', 'mgmt', UDP, '<b>9700/udp</b><br>probe totals (process probe)', fs=11)
d.e('legacyvm', 'watcher', EXT, '<b>file system only</b> (shared folder, no network)<br>BANKA.TXT created or rewritten', fs=11)
d.e('watcher', 'mail', EXT, '<b>465/tcp implicit TLS or 587 STARTTLS</b><br>SMTP AUTH; MIME message with the TXT export', fs=11)
# physical links
for z in ('wan', 'dmz', 'sandbox', 'safety', 'ot', 'mgmt'):
    d.e(z, 'router', PHY, 'veth', group=('phy', z), fs=10)

d.write(OUT, SVG)
