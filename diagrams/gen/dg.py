"""Tiny draw.io generator: absolute-coordinate model, obstacle-avoiding orthogonal
router, label placer, mxGraphModel writer and an SVG preview writer."""
import heapq
import html
import re
import textwrap
from xml.sax.saxutils import quoteattr, escape

G = 10
DIRS = [(1, 0), (0, 1), (-1, 0), (0, -1)]  # R D L U
TURN, PAR, CROSS, BENDON = 6, 14, 2, 8


def up(v):
    return int(-(-int(round(v)) // G) * G)


def plain(label):
    t = re.sub(r'<br\s*/?>', '\n', label)
    t = re.sub(r'<[^>]+>', '', t)
    return html.unescape(t).split('\n')


class D:
    def __init__(self, name):
        self.name = name
        self.V = {}
        self.order = []
        self.E = []
        self.F = []
        self.maxwalk = 2
        self.centerbias = 0.0
        self.X = []   # routing-only obstacles (label areas)

    def obstacle(self, x, y, w, h):
        self.X.append((x, y, w, h))

    # ---- model -------------------------------------------------------
    def v(self, id, label, style, x, y, w, h, parent=None, obst=True, shape='rect',
          ports=None, kind='leaf'):
        assert id not in self.V, id
        for q in (x, y, w, h):
            assert q == int(q), (id, q)
        self.V[id] = dict(id=id, label=label, style=style, x=int(x), y=int(y), w=int(w), h=int(h),
                          parent=parent, obst=obst, shape=shape, ports=ports, kind=kind)
        self.order.append(id)
        return id

    def e(self, src, dst, style, label='', group=None, fs=10):
        assert src in self.V and dst in self.V, (src, dst)
        self.E.append(dict(id='e%d' % (len(self.E) + 1), src=src, dst=dst, style=style, label=label,
                           group=group or ('u', len(self.E)), fs=fs))

    def line(self, pts, style, label='', fs=10, lpos=0.0):
        """An edge with fixed points and no terminals (lifelines, sequence messages)."""
        self.F.append(dict(id='f%d' % (len(self.F) + 1), pts=[(int(x), int(y)) for x, y in pts], style=style,
                           label=label, fs=fs, lpos=lpos))

    # ---- routing -----------------------------------------------------
    def _ports(self, v):
        x0, y0, x1, y1 = v['x'], v['y'], v['x'] + v['w'], v['y'] + v['h']
        out = []
        if v['ports']:
            for fx, fy, d in v['ports']:
                out.append((int(x0 + fx * v['w']), int(y0 + fy * v['h']), d, 0))
            return out
        cb = self.centerbias
        mxc, myc = (x0 + x1) / 2, (y0 + y1) / 2
        xs = list(range(x0 + G, x1, G)) or [(x0 + x1) // 2]
        ys = list(range(y0 + G, y1, G)) or [(y0 + y1) // 2]
        for x in xs:
            out.append((x, y0, 3, abs(x - mxc) * cb))
            out.append((x, y1, 1, abs(x - mxc) * cb))
        for y in ys:
            out.append((x0, y, 2, abs(y - myc) * cb))
            out.append((x1, y, 0, abs(y - myc) * cb))
        return out

    def route(self, margin=60):
        mx = max(v['x'] + v['w'] for v in self.V.values()) + margin
        my = max(v['y'] + v['h'] for v in self.V.values()) + margin
        W, H = mx // G + 1, my // G + 1
        self.size = (mx, my)
        blocked = bytearray(W * H)
        soft = [0] * (W * H)
        for v in self.V.values():
            if v['kind'] == 'child':
                continue
            x0, y0, x1, y1 = v['x'] // G, v['y'] // G, (v['x'] + v['w']) // G, (v['y'] + v['h']) // G
            if v['obst']:
                for j in range(max(0, y0 - 2), min(H, y1 + 3)):
                    for i in range(max(0, x0 - 2), min(W, x1 + 3)):
                        if x0 <= i <= x1 and y0 <= j <= y1:
                            blocked[j * W + i] = 1
                        elif x0 - 1 <= i <= x1 + 1 and y0 - 1 <= j <= y1 + 1:
                            soft[j * W + i] += 5
                        else:
                            soft[j * W + i] += 1
            elif v['kind'] == 'container':
                for i in range(x0, x1 + 1):
                    for j in (y0, y1):
                        soft[j * W + i] += 4
                    for j in range(y0 + 1, min(y1, y0 + 3)):   # header strip with the label
                        soft[j * W + i] += 3
                for j in range(y0, y1 + 1):
                    for i in (x0, x1):
                        soft[j * W + i] += 4
        for (x, y, w, h) in self.X:
            for j in range(max(0, y // G), min(H, (y + h) // G + 1)):
                for i in range(max(0, x // G), min(W, (x + w) // G + 1)):
                    blocked[j * W + i] = 1
        used = [dict(), dict()]  # orientation 0 = horizontal, 1 = vertical : node -> set(groups)
        usedport = {}
        for e in self.E:
            s, t = self.V[e['src']], self.V[e['dst']]
            grp = e['group']

            def walk(p):
                px, py, d = p[:3]
                dx, dy = DIRS[d]
                for k in range(1, self.maxwalk + 1):
                    i, j = px // G + dx * k, py // G + dy * k
                    if not (0 <= i < W and 0 <= j < H):
                        return None
                    if not blocked[j * W + i]:
                        return (j * W + i, k)
                return None

            def portpen(px, py):
                pen = 0
                for q, w_ in (((px, py), 12), ((px - G, py), 3), ((px + G, py), 3), ((px, py - G), 3), ((px, py + G), 3)):
                    g_ = usedport.get(q)
                    if g_ and (g_ - {grp}):
                        pen += w_
                return pen

            tx0, ty0, tx1, ty1 = t['x'] // G, t['y'] // G, (t['x'] + t['w']) // G, (t['y'] + t['h']) // G

            def hfun(n):
                i, j = n % W, n // W
                return max(tx0 - i, 0, i - tx1) + max(ty0 - j, 0, j - ty1)

            goals = {}
            for p in self._ports(t):
                r = walk(p)
                if r:
                    goals.setdefault(r[0], []).append(((p[2] + 2) % 4, p, r[1] + portpen(p[0], p[1]) + p[3]))
            heap = []
            gbest = {}
            prev = {}
            cnt = 0
            for p in self._ports(s):
                r = walk(p)
                if not r:
                    continue
                n, k = r
                c = k + portpen(p[0], p[1]) + soft[n] + p[3]
                st = (n, p[2])
                if c < gbest.get(st, 1e18):
                    gbest[st] = c
                    prev[st] = ('S', p)
                    heapq.heappush(heap, (c + hfun(n), cnt, c, st))
                    cnt += 1
            final = None
            while heap:
                f, _, g, st = heapq.heappop(heap)
                if st[0] == 'END':
                    final = st
                    break
                if g > gbest.get(st, 1e18):
                    continue
                n, d = st
                if n in goals:
                    for (ind, p, k) in goals[n]:
                        c = g + k + (TURN if ind != d else 0)
                        es = ('END', p)
                        if c < gbest.get(es, 1e18):
                            gbest[es] = c
                            prev[es] = st
                            heapq.heappush(heap, (c, cnt, c, es))
                            cnt += 1
                i, j = n % W, n // W
                for nd in range(4):
                    if nd == (d + 2) % 4:
                        continue
                    i2, j2 = i + DIRS[nd][0], j + DIRS[nd][1]
                    if not (0 <= i2 < W and 0 <= j2 < H):
                        continue
                    n2 = j2 * W + i2
                    if blocked[n2]:
                        continue
                    o = nd % 2
                    c = g + 1 + soft[n2]
                    if nd != d:
                        c += TURN
                        if (used[0].get(n, set()) | used[1].get(n, set())) - {grp}:
                            c += BENDON
                    u = used[o].get(n2)
                    if u and (u - {grp}):
                        c += PAR
                    u = used[1 - o].get(n2)
                    if u and (u - {grp}):
                        c += CROSS
                    st2 = (n2, nd)
                    if c < gbest.get(st2, 1e18):
                        gbest[st2] = c
                        prev[st2] = st
                        heapq.heappush(heap, (c + hfun(n2), cnt, c, st2))
                        cnt += 1
            assert final, 'no route %s -> %s' % (e['src'], e['dst'])
            pe = final[1]
            pts = [(pe[0], pe[1])]
            st = prev[final]
            while True:
                n, d = st
                pts.append(((n % W) * G, (n // W) * G))
                pv = prev[st]
                if pv[0] == 'S':
                    ps = pv[1]
                    pts.append((ps[0], ps[1]))
                    break
                st = pv
            pts.reverse()
            # compress collinear
            out = [pts[0]]
            for a in pts[1:]:
                if a == out[-1]:
                    continue
                if len(out) >= 2 and ((out[-2][0] == out[-1][0] == a[0]) or (out[-2][1] == out[-1][1] == a[1])):
                    out[-1] = a
                else:
                    out.append(a)
            e['pts'] = out
            e['sp'], e['tp'] = ps, pe
            usedport.setdefault((ps[0], ps[1]), set()).add(grp)
            usedport.setdefault((pe[0], pe[1]), set()).add(grp)
            for a, b in zip(out, out[1:]):
                o = 0 if a[1] == b[1] else 1
                if o == 0:
                    for x in range(min(a[0], b[0]), max(a[0], b[0]) + 1, G):
                        used[0].setdefault((a[1] // G) * W + x // G, set()).add(grp)
                else:
                    for y in range(min(a[1], b[1]), max(a[1], b[1]) + 1, G):
                        used[1].setdefault((y // G) * W + a[0] // G, set()).add(grp)
        self._labels()

    def _labels(self):
        placed = []
        obst = [(v['x'], v['y'], v['x'] + v['w'], v['y'] + v['h']) for v in self.V.values()
                if v['obst'] and v['kind'] != 'child'] + [(x, y, x + w, y + h) for (x, y, w, h) in self.X]
        segs = []
        for e in self.E:
            for a, b in zip(e['pts'], e['pts'][1:]):
                segs.append((e['id'], min(a[0], b[0]), min(a[1], b[1]), max(a[0], b[0]), max(a[1], b[1])))

        def ov(a, b):
            w = min(a[2], b[2]) - max(a[0], b[0])
            h = min(a[3], b[3]) - max(a[1], b[1])
            return w * h if w > 0 and h > 0 else 0

        for e in self.E:
            if not e['label']:
                continue
            lines = plain(e['label'])
            lw = max(len(l) for l in lines) * e['fs'] * 0.56 + 8
            lh = len(lines) * (e['fs'] + 3) + 4
            pts = e['pts']
            total = sum(abs(a[0] - b[0]) + abs(a[1] - b[1]) for a, b in zip(pts, pts[1:]))
            best = None
            dist = 0
            for a, b in zip(pts, pts[1:]):
                L = abs(a[0] - b[0]) + abs(a[1] - b[1])
                horiz = a[1] == b[1]
                ts = [0.5] if L < 80 else [0.5, 0.3, 0.7, 0.15, 0.85]
                for t in ts:
                    cx, cy = a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t
                    box = (cx - lw / 2, cy - lh / 2, cx + lw / 2, cy + lh / 2)
                    sc = 0
                    for o in obst:
                        sc += ov(box, o) * 10
                    for p in placed:
                        sc += ov(box, p) * 10
                    for (eid, x0, y0, x1, y1) in segs:
                        if eid != e['id'] and ov(box, (x0 - 2, y0 - 2, x1 + 2, y1 + 2)):
                            sc += 400
                    if box[0] < 10 or box[1] < 10 or box[2] > self.size[0] - 10 or box[3] > self.size[1] - 10:
                        sc += 5000
                    if horiz and L < lw:
                        sc += 150
                    if not horiz and L < lh:
                        sc += 150
                    sc += abs(t - 0.5) * 20 - min(L, 300) * 0.2
                    if best is None or sc < best[0]:
                        best = (sc, (dist + L * t) / total * 2 - 1, box)
                dist += L
            e['lx'] = round(best[1], 3)
            e['lbox'] = best[2]
            e['lscore'] = best[0]
            placed.append(best[2])

    # ---- output ------------------------------------------------------
    def absxy(self, v):
        return v['x'], v['y']

    def xml(self):
        mx, my = self.size
        o = ['<mxfile host="app.diagrams.net" agent="CENG501 diagram generator" version="24.7.17">',
             ' <diagram id=%s name=%s>' % (quoteattr(self.name.replace(' ', '-')), quoteattr(self.name)),
             '  <mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
             'arrows="1" fold="1" page="0" pageScale="1" pageWidth="%d" pageHeight="%d" math="0" shadow="0">' % (mx, my),
             '   <root>', '    <mxCell id="0"/>', '    <mxCell id="1" parent="0"/>']
        for id in self.order:
            v = self.V[id]
            px, py = (0, 0)
            if v['parent']:
                p = self.V[v['parent']]
                px, py = p['x'], p['y']
            o.append('    <mxCell id=%s value=%s style=%s vertex="1" parent=%s>' % (
                quoteattr(id), quoteattr(v['label']), quoteattr(v['style']), quoteattr(v['parent'] or '1')))
            o.append('     <mxGeometry x="%d" y="%d" width="%d" height="%d" as="geometry"/>' % (
                v['x'] - px, v['y'] - py, v['w'], v['h']))
            o.append('    </mxCell>')
        for e in self.E:
            s, t = self.V[e['src']], self.V[e['dst']]
            sp, tp = e['sp'], e['tp']
            st = ('edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=1;'
                  'exitX=%.6g;exitY=%.6g;exitDx=0;exitDy=0;entryX=%.6g;entryY=%.6g;entryDx=0;entryDy=0;'
                  'fontSize=%d;labelBackgroundColor=#FFFFFF;' % (
                      (sp[0] - s['x']) / s['w'], (sp[1] - s['y']) / s['h'],
                      (tp[0] - t['x']) / t['w'], (tp[1] - t['y']) / t['h'], e['fs'])) + e['style']
            o.append('    <mxCell id=%s value=%s style=%s edge="1" parent="1" source=%s target=%s>' % (
                quoteattr(e['id']), quoteattr(e['label']), quoteattr(st), quoteattr(e['src']), quoteattr(e['dst'])))
            geo = '     <mxGeometry %srelative="1" as="geometry">' % (('x="%s" ' % e['lx']) if e['label'] else '')
            mid = e['pts'][1:-1]
            if mid:
                o.append(geo)
                o.append('      <Array as="points">')
                for p in mid:
                    o.append('       <mxPoint x="%d" y="%d"/>' % p)
                o.append('      </Array>')
                o.append('     </mxGeometry>')
            else:
                o.append(geo[:-1] + '/>')
            o.append('    </mxCell>')
        for f in self.F:
            st = 'rounded=0;html=1;fontSize=%d;labelBackgroundColor=#FFFFFF;' % f['fs'] + f['style']
            o.append('    <mxCell id=%s value=%s style=%s edge="1" parent="1">' % (
                quoteattr(f['id']), quoteattr(f['label']), quoteattr(st)))
            o.append('     <mxGeometry %srelative="1" as="geometry">' % (('x="%s" ' % f['lpos']) if f['lpos'] else ''))
            o.append('      <mxPoint x="%d" y="%d" as="sourcePoint"/>' % f['pts'][0])
            o.append('      <mxPoint x="%d" y="%d" as="targetPoint"/>' % f['pts'][-1])
            if len(f['pts']) > 2:
                o.append('      <Array as="points">')
                for p in f['pts'][1:-1]:
                    o.append('       <mxPoint x="%d" y="%d"/>' % p)
                o.append('      </Array>')
            o.append('     </mxGeometry>')
            o.append('    </mxCell>')
        o += ['   </root>', '  </mxGraphModel>', ' </diagram>', '</mxfile>', '']
        return '\n'.join(o)

    def svg(self):
        mx, my = self.size
        o = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
             'font-family="Helvetica,Arial,sans-serif">' % (mx, my, mx, my),
             '<rect width="100%" height="100%" fill="white"/>']

        def sty(style, key, dflt):
            m = re.search(r'(?:^|;)%s=([^;]+)' % key, style)
            return m.group(1) if m else dflt

        for id in self.order:
            v = self.V[id]
            fill = sty(v['style'], 'fillColor', '#ffffff')
            stroke = sty(v['style'], 'strokeColor', '#000000')
            if fill in ('none', 'inherit'):
                fill = 'none'
            if stroke in ('none', 'inherit'):
                stroke = 'none' if stroke == 'none' else '#000'
            dash = ' stroke-dasharray="6 4"' if 'dashed=1' in v['style'] else ''
            fs = int(sty(v['style'], 'fontSize', '12'))
            lines = plain(v['label'])
            x, y, w, h = v['x'], v['y'], v['w'], v['h']
            if 'whiteSpace=wrap' in v['style'] and v['shape'] not in ('class', 'actor'):
                maxc = max(8, int((w - 12) / (fs * 0.54)))
                wrapped = []
                for l in lines:
                    wrapped += textwrap.wrap(l, maxc) or ['']
                lines = wrapped
            if v['shape'] == 'ellipse':
                o.append('<ellipse cx="%d" cy="%d" rx="%d" ry="%d" fill="%s" stroke="%s"%s/>' % (
                    x + w / 2, y + h / 2, w / 2, h / 2, fill, stroke, dash))
            elif v['shape'] == 'actor':
                cx = x + w / 2
                o.append('<circle cx="%d" cy="%d" r="8" fill="%s" stroke="%s"/>' % (cx, y + 8, fill, stroke))
                o.append('<path d="M%d %d V%d M%d %d H%d M%d %d L%d %d L%d %d" fill="none" stroke="%s"/>' % (
                    cx, y + 16, y + 40, x, y + 24, x + w, x, y + h, cx, y + 40, x + w, y + h, stroke))
            elif v['shape'] == 'line':
                o.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#000"/>' % (x, y + h / 2, x + w, y + h / 2))
            elif v['shape'] == 'none':
                pass
            else:
                o.append('<rect x="%d" y="%d" width="%d" height="%d" fill="%s" stroke="%s"%s/>' % (
                    x, y, w, h, fill, stroke, dash))
                if v['shape'] == 'class':
                    ss = int(sty(v['style'], 'startSize', '26'))
                    o.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s"/>' % (x, y + ss, x + w, y + ss, stroke))
            if v['shape'] == 'actor':
                ty = y + h + fs + 2
                for l in lines:
                    o.append('<text x="%d" y="%d" font-size="%d" text-anchor="middle">%s</text>' % (
                        x + w / 2, ty, fs, escape(l)))
                    ty += fs + 3
                continue
            left = 'align=left' in v['style']
            top = 'verticalAlign=top' in v['style'] or v['shape'] in ('class',) or 'umlFrame' in v['style']
            lh = fs + 3
            ty = y + fs + 4 if top else y + h / 2 - len(lines) * lh / 2 + fs
            if v['shape'] == 'class':
                ty = y + fs + 5
            for l in lines:
                if left:
                    o.append('<text x="%d" y="%d" font-size="%d">%s</text>' % (x + 6, ty, fs, escape(l)))
                else:
                    o.append('<text x="%d" y="%d" font-size="%d" text-anchor="middle">%s</text>' % (
                        x + w / 2, ty, fs, escape(l)))
                ty += lh
        free = []
        for f in self.F:
            a, b = f['pts'][0], f['pts'][-1]
            lines = plain(f['label']) if f['label'] else []
            lw = max([len(l) for l in lines] or [0]) * f['fs'] * 0.56 + 8
            lh = len(lines) * (f['fs'] + 3) + 4
            t = 0.5 + f['lpos'] / 2
            cx, cy = a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t
            up_ = lh / 2 + 2 if 'verticalAlign=bottom' in f['style'] else 0
            free.append(dict(f, lbox=(cx - lw / 2, cy - lh / 2 - up_, cx + lw / 2, cy + lh / 2 - up_)))
        for e in self.E + free:
            col = sty(e['style'], 'strokeColor', '#000000')
            dash = ' stroke-dasharray="6 4"' if 'dashed=1' in e['style'] else ''
            sw = sty(e['style'], 'strokeWidth', '1')
            o.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="%s"%s/>' % (
                ' '.join('%d,%d' % p for p in e['pts']), col, sw, dash))
            a, b = e['pts'][-2], e['pts'][-1]
            ea = sty(e['style'], 'endArrow', 'classic')
            if ea != 'none':
                dx = (b[0] > a[0]) - (b[0] < a[0])
                dy = (b[1] > a[1]) - (b[1] < a[1])
                sz = 12 if ea == 'block' else 8
                p1 = (b[0] - dx * sz - dy * sz / 2, b[1] - dy * sz - dx * sz / 2)
                p2 = (b[0] - dx * sz + dy * sz / 2, b[1] - dy * sz + dx * sz / 2)
                fillc = 'white' if ('endFill=0' in e['style'] and ea == 'block') else ('none' if 'endFill=0' in e['style'] else col)
                o.append('<path d="M%d %d L%d %d L%d %d %s" fill="%s" stroke="%s"/>' % (
                    p1[0], p1[1], b[0], b[1], p2[0], p2[1], 'Z' if ea in ('block',) else '', fillc, col))
            sa = sty(e['style'], 'startArrow', 'none')
            if sa in ('diamondThin', 'diamond'):
                a = e['pts'][0]
                o.append('<rect x="%d" y="%d" width="8" height="8" fill="white" stroke="%s" transform="rotate(45 %d %d)"/>' % (
                    a[0] - 4, a[1] - 4, col, a[0], a[1]))
            if e['label']:
                bx = e['lbox']
                o.append('<rect x="%d" y="%d" width="%d" height="%d" fill="white" opacity="0.9"/>' % (
                    bx[0], bx[1], bx[2] - bx[0], bx[3] - bx[1]))
                ty = bx[1] + e['fs'] + 1
                for l in plain(e['label']):
                    o.append('<text x="%d" y="%d" font-size="%d" text-anchor="middle" fill="%s">%s</text>' % (
                        (bx[0] + bx[2]) / 2, ty, e['fs'], col, escape(l)))
                    ty += e['fs'] + 3
        o.append('</svg>')
        return '\n'.join(o)

    def report(self):
        bad = [(e['id'], e['src'], e['dst'], e['label'], round(e['lscore'])) for e in self.E
               if e['label'] and e['lscore'] > 300]
        print(self.name, 'vertices', len(self.V), 'edges', len(self.E), 'size', self.size,
              'labels with collisions', len(bad))
        for b in bad:
            print('   ', b)

    def write(self, drawio_path, svg_path):
        if self.E:
            self.route()
        else:
            xs = [v['x'] + v['w'] for v in self.V.values()] + [p[0] for f in self.F for p in f['pts']]
            ys = [v['y'] + v['h'] for v in self.V.values()] + [p[1] for f in self.F for p in f['pts']]
            self.size = (max(xs) + 40, max(ys) + 40)
        open(drawio_path, 'w', encoding='utf-8').write(self.xml())
        open(svg_path, 'w', encoding='utf-8').write(self.svg())
        self.report()
