"""diagrams/gui-mockup.drawio: mock-up of the monitoring dashboard, same layout as gui/DashboardPanel.java."""
import sys
from dg import D

OUT, SVG = sys.argv[1], sys.argv[2]
d = D('GUI mock-up')
X, Y = 40, 90
PANEL = 'rounded=0;whiteSpace=wrap;html=1;container=1;collapsible=0;fillColor=%s;strokeColor=%s;'
TXT = 'text;html=1;whiteSpace=wrap;strokeColor=none;fillColor=none;align=%s;verticalAlign=middle;fontSize=%d;fontColor=%s;'


def box(id, x, y, w, h, label='', fill='#FFFFFF', stroke='#D0D5DD', parent='win', extra=''):
    d.v(id, label, PANEL % (fill, stroke) + 'align=left;verticalAlign=top;spacingLeft=10;spacingTop=6;fontSize=13;' + extra,
        x, y, w, h, parent=parent, kind='child' if parent else 'leaf', obst=False)


def text(id, x, y, w, h, label, parent, fs=11, align='left', color='#1D2939'):
    d.v(id, label, TXT % (align, fs, color), x, y, w, h, parent=parent, kind='child', obst=False)


d.v('title', '<b>GUI mock-up: network security and performance monitor (Swing dashboard, 1440 x 900)</b><br>'
    'Same regions as gui/DashboardPanel.java. All values are illustrative placeholders, not measurements.',
    'text;html=1;align=left;verticalAlign=top;fontSize=15;strokeColor=none;fillColor=none;whiteSpace=wrap;', 40, 20, 1100, 50)
d.v('win', '', PANEL % ('#F2F4F7', '#667085') + 'strokeWidth=2;', X, Y, 1410, 900, obst=False, kind='container')
# header
text('h.title', X + 20, Y + 10, 330, 40, '<b>DigiBank / SmartCity bridge</b>', 'win', 18)
text('h.sub', X + 350, Y + 10, 400, 40, 'Network security and performance monitor', 'win', 13, color='#667085')
d.v('h.badge', '<b>&#9888; 3 conditions need attention</b>', 'rounded=0;whiteSpace=wrap;html=1;fontSize=12;fillColor=#FEF0C7;'
    'strokeColor=#F79009;fontColor=#7A2E0E;', X + 960, Y + 15, 260, 30, parent='win', kind='child', obst=False)
text('h.clock', X + 1230, Y + 10, 160, 40, 'yyyy-MM-dd  HH:mm:ss', 'win', 12, 'right', '#667085')
# tiles
tiles = [('Latency p50', 'ms', '000', 'median', None), ('Latency p95', 'ms', '000', '&#10004; within 250 ms', 'ok'),
         ('Latency p99', 'ms', '000', 'tail', None), ('Offered', 'req/s', '000', 'at the public API', None),
         ('Successful', 'req/s', '000', '00% of offered', None), ('Error rate', '%', '0.00', 'failed / offered', None),
         ('Legit. rejected', '%', '0.0', '429 and 503', None), ('Emergency avail.', '%', '00.00', '&#9888; below 99.5%', 'warn'),
         ('Telemetry avail.', '%', '000.00', '&#10004; meets 99.5%', 'ok')]
group = [0, 0, 0, 1, 1, 2, 2, 3, 3]
x = X + 20
for i, (lab, unit, val, note, lvl) in enumerate(tiles):
    if i:
        x += 20 if group[i] != group[i - 1] else 10
    fill, stroke, ncol = ('#FFFFFF', '#D0D5DD', '#667085')
    if lvl == 'warn':
        fill, stroke, ncol = ('#FEF0C7', '#F79009', '#7A2E0E')
    if lvl == 'ok':
        ncol = '#067647'
    d.v('tile%d' % i, '%s<br><span style="font-size:26px"><b>%s</b></span> %s<br><font color="%s"><b>%s</b></font>' % (
        lab, val, unit, ncol, note), 'rounded=0;whiteSpace=wrap;html=1;align=left;verticalAlign=middle;spacingLeft=10;'
        'fontSize=12;fillColor=%s;strokeColor=%s;' % (fill, stroke), x, Y + 60, 140, 120, parent='win', kind='child', obst=False)
    x += 140
# charts
SER = 'endArrow=none;strokeColor=%s;strokeWidth=%s;%s'


def chart(id, x0, title, unit, series, ticks, threshold=None):
    box(id, x0, Y + 190, 680, 310, '<b>%s</b>  <font color="#667085" style="font-size:11px">%s, last 120 s</font>' % (title, unit))
    lx = x0 + 400
    for n, (name, col, wdt, dash, pts) in enumerate(series):
        text('%s.lg%d' % (id, n), lx + n * 90, Y + 195, 90, 20, '<font color="%s">&#9472;&#9472;</font> %s' % (col, name), id, 10)
    px, py, pw, ph = x0 + 60, Y + 240, 520, 220
    box(id + '.plot', px, py, pw, ph, '', '#FFFFFF', '#EAECF0', id)
    for k, t in enumerate(ticks):
        text('%s.y%d' % (id, k), x0 + 10, py + ph - 10 - k * ph // (len(ticks) - 1), 40, 20, t, id, 10, 'right', '#667085')
    for k, t in enumerate(['-120 s', '-90 s', '-60 s', '-30 s', 'now']):
        text('%s.x%d' % (id, k), px - 30 + k * pw // 4, py + ph + 10, 60, 20, t, id, 10, 'center', '#667085')
    for n, (name, col, wdt, dash, pts) in enumerate(series):
        d.line([(px + int(fx * pw), py + ph - int(fy * ph)) for fx, fy in pts], SER % (col, wdt, 'dashed=1;' if dash else ''))
        text('%s.end%d' % (id, n), px + pw + 10, py + ph - int(pts[-1][1] * ph) - 10, 90, 20,
             '<font color="%s">%s</font> <b>000</b>' % (col, name), id, 10)
    if threshold is not None:
        yy = py + ph - int(threshold[0] * ph)
        d.line([(px, yy), (px + pw, yy)], 'endArrow=none;dashed=1;dashPattern=2 3;strokeColor=#1D2939;verticalAlign=bottom;',
               threshold[1], fs=10, lpos=-0.6)


flat = lambda a, b: [(0, a), (0.6, a), (0.66, b), (1, b)]
chart('c1', X + 20, 'Payment latency', 'ms',
      [('p50', '#12B76A', 1, False, flat(0.08, 0.16)), ('p95', '#2E7FE0', 3, False, flat(0.2, 0.46)),
       ('p99', '#F2642B', 1, True, flat(0.28, 0.76))], ['0', '200', '400', '600'], (0.42, '<b>250 ms target (p95)</b>'))
chart('c2', X + 710, 'Throughput', 'requests/s',
      [('offered', '#2E7FE0', 3, False, flat(0.33, 0.86)), ('successful', '#12B76A', 1, False, flat(0.33, 0.36)),
       ('rejected', '#F2642B', 1, True, flat(0.0, 0.5))], ['0', '200', '400', '600'])
# zones
by = Y + 510
box('zones', X + 20, by, 470, 260, '<b>Zones</b>')
text('zones.note', X + 250, by + 5, 230, 26, 'stale after 3 s, down after 10 s', 'zones', 11, 'right', '#667085')
zones = [('banking', 'DMZ', '127.0.10.1:8443', 'queue depth 00', 'UP', False), ('crypto', 'Sandbox', '127.0.30.1:9100', 'third-party code', 'STALE', True),
         ('city', 'OT', '127.0.40.1:9443, 9444', 'command p95 0.0 ms', 'UP', False),
         ('emergency', 'Safety', '127.0.20.1:9543', 'priority path', 'UP', False),
         ('monitor', 'Management', '127.0.50.1:9700, 9701', 'datagrams 0,000', 'UP', False)]
for i, (proc, zone, addr, note, st, untr) in enumerate(zones):
    ry = by + 40 + i * 44
    fill = '#FEF0C7' if untr else '#FFFFFF'
    d.v('z%d' % i, '', 'rounded=0;html=1;container=1;collapsible=0;fillColor=%s;strokeColor=#EAECF0;' % fill, X + 20, ry, 470, 44, parent='zones',
        kind='child', obst=False)
    text('z%d.a' % i, X + 30, ry + 2, 120, 40, '%s <b>%s</b><br><font color="#667085" style="font-size:10px">&nbsp;&nbsp;&nbsp;&nbsp;%s</font>' % (
        '<font color="#B54708">&#9888;</font>' if untr else '<font color="#067647">&#10004;</font>', proc, zone), 'z%d' % i, 12)
    text('z%d.b' % i, X + 150, ry + 2, 170, 40, '%s<br><font color="#667085" style="font-size:10px">%s</font>' % (addr, note), 'z%d' % i, 11)
    text('z%d.c' % i, X + 320, ry + 2, 80, 40, '<b><font color="%s">%s</font></b><br><font color="#667085" style="font-size:10px">0.0 s ago</font>' % (
        '#B54708' if st != 'UP' else '#067647', st), 'z%d' % i, 11)
    text('z%d.d' % i, X + 400, ry + 2, 85, 40, 'data<br><b>%s</b>' % ('UNTRUSTED' if untr else 'trusted'), 'z%d' % i, 10,
         color='#7A2E0E' if untr else '#667085')
# audit
box('audit', X + 20, by + 270, 470, 100, '<b>Audit trail</b>')
for k, (lab, val, xx, w) in enumerate((('Last record', '<b>#00,000</b>', 0, 120),
                                       ('Witnessed checkpoint', '<b>#00,000</b> <font style="font-size:10px" color="#667085">0.0 s ago</font>', 120, 180),
                                       ('Verifier', '<font color="#067647">&#10004;</font> <b>OK</b> | MISMATCH', 300, 160))):
    text('audit.l%d' % k, X + 30 + xx, by + 300, w, 20, lab, 'audit', 10, color='#667085')
    text('audit.v%d' % k, X + 30 + xx, by + 322, w, 36, val, 'audit', 16 if k < 2 else 13)
# alerts
ax = X + 500
box('alerts', ax, by, 890, 370, '<b>Intrusion alerts</b>  <font color="#667085" style="font-size:11px">newest first, 00 kept</font>')
text('alerts.cnt', ax + 420, by + 5, 460, 26, 'gateway rejections <b>000</b>&nbsp;&nbsp;&nbsp;&nbsp;forged metric datagrams dropped <b>000</b>', 'alerts', 11, 'right', '#667085')
cols = [('Time', 10, 80), ('Process', 90, 90), ('Alert', 180, 170), ('Detail', 350, 430), ('Source', 780, 100)]
for name, cx, cw in cols:
    text('alerts.h.' + name, ax + cx, by + 40, cw, 26, name, 'alerts', 11, color='#667085')
rows = [('HH:mm:ss', 'city', '&#10006; <b>bad_signature</b>', 'UNLOCK_CHARGER charger-07 signature does not verify', 'trusted', False),
        ('HH:mm:ss', 'banking', '&#10006; <b>bad_session</b>', 'expired or unknown session token from 198.51.100.23', 'trusted', False),
        ('HH:mm:ss', 'crypto', '&#9888; <b>crypto.provider</b>', '<i>literal text, HTML is never rendered</i>', '<b>UNTRUSTED</b>', True),
        ('HH:mm:ss', 'city', '&#10006; <b>replay_nonce</b>', 'nonce seen before, seq=00000 from banking', 'trusted', False),
        ('HH:mm:ss', 'banking', '&#9888; <b>busy</b>', 'rate limit: 000 requests refused from 203.0.113.41', 'trusted', False),
        ('HH:mm:ss', 'monitor', '&#10006; <b>forged_metric</b>', 'datagram claims proc=city, sent from 127.0.30.1', 'trusted', False),
        ('HH:mm:ss', 'banking', '&#9888; <b>bad_input</b>', "login rejected: user=' OR 1=1 -- from 203.0.113.41", 'trusted', False),
        ('HH:mm:ss', 'city', '&#10006; <b>out_of_scope</b>', 'EMERGENCY_OVERRIDE is not served on this listener', 'trusted', False)]
for r, row in enumerate(rows):
    ry = by + 70 + r * 36
    rid = 'ar%d' % r
    d.v(rid, '', 'rounded=0;html=1;container=1;collapsible=0;fillColor=%s;strokeColor=#EAECF0;' % ('#FEF0C7' if row[5] else '#FFFFFF'),
        ax, ry, 890, 36, parent='alerts', kind='child', obst=False)
    for (name, cx, cw), val in zip(cols, row[:5]):
        text('%s.%s' % (rid, name), ax + cx, ry + 3, cw, 30, val.replace("'", '&#39;'), rid, 11)
# annotations
NOTE = ('shape=note;whiteSpace=wrap;html=1;backgroundOutline=1;size=12;align=left;verticalAlign=top;spacingLeft=6;'
        'spacingTop=2;spacingRight=12;fontSize=11;fillColor=#FFFBEA;strokeColor=#D6B656;')
notes = [
    (90, 110, '<b>A. Header</b><br>Attention badge counts tiles and zones in a warning state. Clock of the monitor host.'),
    (210, 200, '<b>B. Metric tiles (9, four groups)</b><br>Latency p50/p95/p99 of pay.latency with the 250 ms target; offered and successful '
     'throughput; error rate; share of legitimate requests answered 429/503; Emergency Override and Grid Telemetry availability against 99.5%. '
     'Availability comes from AvailabilityProbe (measured from outside), never from self-reported metrics.'),
    (420, 110, '<b>C. Charts</b><br>Rolling 120 s, one sample per second: payment latency with the dotted 250 ms line; offered, successful and rejected requests/s.'),
    (540, 170, '<b>D. Zones</b><br>One row per process and zone with its address and ports; UP / STALE (3 s) / DOWN (10 s) from the last authenticated datagram. '
     'crypto is always shown as UNTRUSTED data.'),
    (720, 130, '<b>E. Audit trail</b><br>Last audit index reported by the city, last checkpoint stored by the witness and its age, verifier status (OK or MISMATCH after a conflicting checkpoint).'),
    (860, 130, '<b>F. Intrusion alerts</b><br>Newest first; time, process, alert name (reject reason), detail, source trust. Text from the network is painted literally. '
     'Counters of gateway rejections and of forged metric datagrams dropped by the collector.')]
for i, (ny, nh, t) in enumerate(notes):
    d.v('note%d' % i, t, NOTE, X + 1450, ny, 380, nh)
d.write(OUT, SVG)
