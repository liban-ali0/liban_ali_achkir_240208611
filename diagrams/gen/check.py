"""Independent validation of a .drawio file: XML parses, ids unique, edges reference
existing cells, and no two vertex geometries overlap unless one is an ancestor of the other.
Also checks that no edge segment passes through a leaf vertex that is not one of its endpoints."""
import sys
import xml.etree.ElementTree as ET


def main(path):
    root = ET.parse(path).getroot()
    assert root.tag == 'mxfile'
    dia = root.find('diagram')
    model = dia.find('mxGraphModel')
    cells = model.find('root').findall('mxCell')
    ids = [c.get('id') for c in cells]
    assert len(ids) == len(set(ids)), 'duplicate ids'
    by = {c.get('id'): c for c in cells}
    geo = {}
    edges = []
    free = []
    for c in cells:
        if c.get('vertex') == '1':
            g = c.find('mxGeometry')
            geo[c.get('id')] = [float(g.get('x', 0)), float(g.get('y', 0)), float(g.get('width')), float(g.get('height'))]
            assert c.get('parent') in by
        elif c.get('edge') == '1':
            if c.get('source') is None and c.get('target') is None:
                g = c.find('mxGeometry')
                kinds = {p.get('as') for p in g.findall('mxPoint')}
                assert {'sourcePoint', 'targetPoint'} <= kinds, 'free edge without end points: ' + c.get('id')
                free.append(c)
                continue
            assert c.get('source') in by and c.get('target') in by, c.get('id')
            edges.append(c)

    def ancestors(i):
        out = []
        p = by[i].get('parent')
        while p in geo:
            out.append(p)
            p = by[p].get('parent')
        return out

    absg = {}
    anc = {}
    for i, (x, y, w, h) in geo.items():
        a = ancestors(i)
        anc[i] = set(a)
        for p in a:
            x += geo[p][0]
            y += geo[p][1]
        absg[i] = (x, y, x + w, y + h)
    for i, (x0, y0, x1, y1) in absg.items():   # children must lie inside their parent
        p = by[i].get('parent')
        if p in absg:
            P = absg[p]
            assert x0 >= P[0] and y0 >= P[1] and x1 <= P[2] and y1 <= P[3], 'child outside parent: ' + i
    keys = list(absg)
    n = 0
    for a in range(len(keys)):
        A = absg[keys[a]]
        for b in range(a + 1, len(keys)):
            if keys[a] in anc[keys[b]] or keys[b] in anc[keys[a]]:
                continue
            B = absg[keys[b]]
            if min(A[2], B[2]) - max(A[0], B[0]) > 0 and min(A[3], B[3]) - max(A[1], B[1]) > 0:
                n += 1
                print('OVERLAP', keys[a], keys[b], A, B)
    def is_solid(i):
        st = by[i].get('style', '')
        if 'container=1' in st:
            return False
        p = by[i].get('parent')
        if p in by and ('swimlane' in by[p].get('style', '') or p == 'legend'):
            return False
        return True
    ends = {e.get('source') for e in edges} | {e.get('target') for e in edges}
    solid = [i for i in absg if is_solid(i) or i in ends]
    through = 0
    for e in edges:
        s, t = e.get('source'), e.get('target')
        st = dict(kv.split('=', 1) for kv in e.get('style').split(';') if '=' in kv)
        S, T = absg[s], absg[t]
        pts = [(S[0] + float(st['exitX']) * (S[2] - S[0]), S[1] + float(st['exitY']) * (S[3] - S[1]))]
        arr = e.find('mxGeometry').find('Array')
        if arr is not None:
            pts += [(float(p.get('x')), float(p.get('y'))) for p in arr.findall('mxPoint')]
        pts.append((T[0] + float(st['entryX']) * (T[2] - T[0]), T[1] + float(st['entryY']) * (T[3] - T[1])))
        for a, b in zip(pts, pts[1:]):
            assert abs(a[0] - b[0]) < 0.05 or abs(a[1] - b[1]) < 0.05, ('non-orthogonal segment', e.get('id'), a, b)
            x0, x1 = sorted((a[0], b[0]))
            y0, y1 = sorted((a[1], b[1]))
            for i in solid:
                if i in (s, t) or i in anc[s] or i in anc[t]:
                    continue
                R = absg[i]
                if min(x1, R[2]) - max(x0, R[0]) >= 0 and min(y1, R[3]) - max(y0, R[1]) >= 0:
                    # touching or crossing a non-endpoint shape
                    if min(x1, R[2]) - max(x0, R[0]) > 0 or min(y1, R[3]) - max(y0, R[1]) > 0:
                        through += 1
                        print('EDGE THROUGH SHAPE', e.get('id'), s, t, 'hits', i)
    for e in free:   # fixed-point edges: must not pass through any solid vertex at all
        g = e.find('mxGeometry')
        pp = {p.get('as'): (float(p.get('x')), float(p.get('y'))) for p in g.findall('mxPoint')}
        arr = g.find('Array')
        pts = [pp['sourcePoint']] + ([(float(p.get('x')), float(p.get('y'))) for p in arr.findall('mxPoint')] if arr is not None else []) + [pp['targetPoint']]
        for a, b in zip(pts, pts[1:]):
            x0, x1 = sorted((a[0], b[0]))
            y0, y1 = sorted((a[1], b[1]))
            for i in solid:
                R = absg[i]
                if min(x1, R[2]) - max(x0, R[0]) > 0 and min(y1, R[3]) - max(y0, R[1]) >= 0 and (x1 > x0) or \
                   min(y1, R[3]) - max(y0, R[1]) > 0 and min(x1, R[2]) - max(x0, R[0]) >= 0 and (y1 > y0):
                    if min(x1, R[2]) - max(x0, R[0]) > 0 and min(y1, R[3]) - max(y0, R[1]) > 0 or \
                       (y0 == y1 and R[1] < y0 < R[3] and min(x1, R[2]) - max(x0, R[0]) > 0) or \
                       (x0 == x1 and R[0] < x0 < R[2] and min(y1, R[3]) - max(y0, R[1]) > 0):
                        through += 1
                        print('FREE EDGE THROUGH SHAPE', e.get('id'), 'hits', i)
    edges = edges + free
    print('%s: OK xml, %d cells, %d vertices, %d edges, %d overlaps, %d edge-through-shape' % (
        path.split('/')[-1], len(cells), len(geo), len(edges), n, through))
    return 1 if n or through else 0


if __name__ == '__main__':
    sys.exit(max(main(p) for p in sys.argv[1:]))
