#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Build the brand SVGs in assets/brand/ (mark, wordmark, lockups, app icons, DM icon).

Build-time tool, not a project dependency. It needs fontTools and the Newsreader variable font
(SIL OFL 1.1, https://github.com/google/fonts/tree/main/ofl/newsreader) only to turn the word
"harmony" into outlines, so the shipped SVGs don't depend on installed fonts:

  python3 -m venv /tmp/v && /tmp/v/bin/pip install fonttools
  /tmp/v/bin/python scripts/brand-build.py "Newsreader[opsz,wght].ttf" assets/brand
"""
import math
import sys
from pathlib import Path

from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

# Split so that reuse doesn't read the generated header as this file's own tag.
HEADER = ("<!--\n  SPDX-FileCopyright" "Text: 2026 Harmony contributors\n"
          "  SPDX-License-" "Identifier: Apache-2.0 OR MIT\n-->\n")

# Colours, see docs/design/README.md
INK, FOREST, SAGE, TERRA, CREAM = "#131418", "#2a3c30", "#a5ca99", "#e3906b", "#f1debe"
FERN, RUST = "#2c6a49", "#a3441f"


def num(v):
    return ("%.2f" % v).rstrip("0").rstrip(".")


# ---- wordmark ---------------------------------------------------------------------------------

def wordmark_path(font_path, size=100.0, tracking=0.012):
    f = TTFont(font_path)
    f = instantiateVariableFont(f, {"wght": 400, "opsz": 40}, inplace=False)
    gs, cmap, upm = f.getGlyphSet(), f.getBestCmap(), f["head"].unitsPerEm
    s = size / upm
    pen = SVGPathPen(gs, ntos=num)
    bp = BoundsPen(gs)
    x = 0.0
    for ch in "harmony":
        g = cmap[ord(ch)]
        gs[g].draw(TransformPen(pen, (s, 0, 0, -s, x, 0)))
        gs[g].draw(TransformPen(bp, (s, 0, 0, -s, x, 0)))
        x += gs[g].width * s + tracking * size
    xmin, ymin, xmax, ymax = bp.bounds
    xh = f["OS/2"].sxHeight * s
    return pen.getCommands(), (xmin, ymin, xmax, ymax), xh


# ---- mark -------------------------------------------------------------------------------------

def wave(x0, x1, amp, n, sign=1, y=64):
    seg = (x1 - x0) / n
    d = "M%s %s" % (num(x0), num(y))
    for i in range(n):
        s = sign * (1 if i % 2 == 0 else -1)
        a = x0 + i * seg
        d += "C%s %s %s %s %s %s" % (num(a + 0.3642 * seg), num(y - s * amp * 1.3),
                                      num(a + 0.6358 * seg), num(y - s * amp * 1.3), num(a + seg), num(y))
    return d


def inner_wave(x0, x1, amp, k, sign=1, y=64, n=48):
    """Second harmonic from node to node, crossing at the middle: y = amp * sin(2t) * sin(t)^k.
    The sin(t)^k factor makes each lobe leave its node flatter than the outer line, so the inner wave
    stays inside the outer lobes all the way and meets them only at the nodes (under the node dots).
    Drawn as a smooth Catmull-Rom spline through n+1 samples."""
    pts = []
    for i in range(n + 1):
        t = math.pi * i / n
        pts.append((x0 + (x1 - x0) * i / n, y - sign * amp * math.sin(2 * t) * math.sin(t) ** k))
    d = "M%s %s" % (num(pts[0][0]), num(pts[0][1]))
    for i in range(n):
        p0 = pts[max(i - 1, 0)]
        p1, p2 = pts[i], pts[i + 1]
        p3 = pts[min(i + 2, n)]
        c1 = (p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6)
        c2 = (p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6)
        d += "C%s %s %s %s %s %s" % (num(c1[0]), num(c1[1]), num(c2[0]), num(c2[1]),
                                      num(p2[0]), num(p2[1]))
    return d


def mark_group(c1, c2, cn, small=False):
    """Standing wave between two nodes, in a 128 x 128 box.
    Fundamental (outer, two mirrored lobes) plus the second harmonic (inner, crossing at the middle).
    The small variant has thicker strokes, bigger nodes and taller lobes."""
    sw1, sw2, r = (7, 6, 10.5) if small else (3, 2.4, 5.5)
    x0, x1 = (14, 114) if not small else (18, 110)
    a1, a2 = (40, 24) if small else (34, 30)
    # Fitted so the stroke edges never touch outside the node dots (gap >= 0.8 small, 1.8 large).
    p1 = wave(x0, x1, a1, 1) + wave(x0, x1, a1, 1, -1)
    p2 = inner_wave(x0, x1, a2, 1.5) + inner_wave(x0, x1, a2, 1.5, -1)
    g = ('<g fill="none" stroke-linecap="round" stroke-linejoin="round">\n'
         '  <path d="%s" stroke="%s" stroke-width="%s"/>\n'
         '  <path d="%s" stroke="%s" stroke-width="%s"/>\n</g>\n' % (p1, c1, sw1, p2, c2, sw2))
    g += '<circle cx="%s" cy="64" r="%s" fill="%s"/>\n<circle cx="%s" cy="64" r="%s" fill="%s"/>\n' % (
        x0, r, cn, x1, r, cn)
    return g


def round_group(c1, c2, cn, small=False):
    """Circular variant: the outer line is a full circle through the two nodes; the second
    harmonic runs node to node inside it, clear of the circle except under the node dots."""
    sw1, sw2, r = (7, 6, 10.5) if small else (3, 2.4, 5.5)
    R = 46
    x0, x1 = 64 - R, 64 + R
    g = ('<g fill="none" stroke-linecap="round" stroke-linejoin="round">\n'
         '  <circle cx="64" cy="64" r="%s" stroke="%s" stroke-width="%s"/>\n'
         '  <path d="%s" stroke="%s" stroke-width="%s"/>\n</g>\n' % (
             R, c1, sw1, inner_wave(x0, x1, 30, 0.5) + inner_wave(x0, x1, 30, 0.5, -1), c2, sw2))
    g += '<circle cx="%s" cy="64" r="%s" fill="%s"/>\n<circle cx="%s" cy="64" r="%s" fill="%s"/>\n' % (
        x0, r, cn, x1, r, cn)
    return g


def svg(w, h, body, vb=None, title="harmony"):
    vb = vb or "0 0 %s %s" % (w, h)
    return (HEADER + '<svg xmlns="http://www.w3.org/2000/svg" width="%s" height="%s" viewBox="%s" role="img">\n'
            "<title>%s</title>\n%s</svg>\n" % (w, h, vb, title, body))


# ---- DM icon (24 x 24 grid, 1.5 stroke, round caps and joins) ------------------------------------

def dm_svg(kind, stroke):
    attrs = 'fill="none" stroke="%s" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"' % stroke
    if kind == "bubble-wave":
        body = ('<path d="M7.5 3.5H16.5A4.5 4.5 0 0 1 21 8V12.5A4.5 4.5 0 0 1 16.5 17H12L7 20.5V17H7.5A4.5 4.5 0 0 1 3 12.5V8A4.5 4.5 0 0 1 7.5 3.5Z"/>\n'
                '<path d="M7.5 10.25q2.25-3.5 4.5 0t4.5 0"/>')
    elif kind == "bubble-dots":
        body = ('<path d="M12 3.5A8.5 8 0 0 1 20.5 11.5A8.5 8 0 0 1 12 19.5H11L6.5 21.2L7.2 17.6A8.5 8 0 0 1 3.5 11.5A8.5 8 0 0 1 12 3.5Z"/>\n'
                '<path d="M8.25 11.5h.01M12 11.5h.01M15.75 11.5h.01" stroke-width="2.25"/>')
    elif kind == "two-bubbles":
        front = "M13.5 9H18A3.5 3.5 0 0 1 21.5 12.5V14A3.5 3.5 0 0 1 18 17.5L18.5 20.8L14.8 17.5H13.5A3.5 3.5 0 0 1 10 14V12.5A3.5 3.5 0 0 1 13.5 9Z"
        body = ('<defs><mask id="gap"><rect width="24" height="24" fill="#fff"/>'
                '<path d="%s" fill="#000" stroke="#000" stroke-width="4" stroke-linejoin="round"/></mask></defs>\n'
                '<path mask="url(#gap)" d="M6 2.5H10.5A3.5 3.5 0 0 1 14 6V6.5A3.5 3.5 0 0 1 10.5 10H8L5 12.5V10H6A3.5 3.5 0 0 1 2.5 6.5V6A3.5 3.5 0 0 1 6 2.5Z"/>\n'
                '<path d="%s"/>' % (front, front))
    else:
        raise ValueError(kind)
    return svg(24, 24, "<g %s>\n%s\n</g>\n" % (attrs, body), title="Direct messages")


def main():
    font, out = sys.argv[1], Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)

    def w(name, text):
        (out / name).write_text(text)

    # mark
    w("mark.svg", svg(128, 128, mark_group(CREAM, SAGE, TERRA)))
    w("mark-light.svg", svg(128, 128, mark_group(INK, FERN, RUST)))
    w("mark-mono-cream.svg", svg(128, 128, mark_group(CREAM, CREAM, CREAM)))
    w("mark-mono-ink.svg", svg(128, 128, mark_group(INK, INK, INK)))

    # wordmark
    d, (x0, y0, x1, y1), xh = wordmark_path(font)
    pad = 6
    vb = "%s %s %s %s" % (num(x0 - pad), num(y0 - pad), num(x1 - x0 + 2 * pad), num(y1 - y0 + 2 * pad))
    ww, wh = round(x1 - x0 + 2 * pad), round(y1 - y0 + 2 * pad)
    for name, col in (("wordmark.svg", CREAM), ("wordmark-light.svg", INK)):
        w(name, svg(ww, wh, '<path fill="%s" d="%s"/>\n' % (col, d), vb))

    # lockup: mark (scaled to ~ 1.9 x-height tall) left of the wordmark, centred on the x-height band
    def lockup(c1, c2, cn, ct, group=mark_group):
        mh = 160.0
        s = mh / 128
        gap = 30
        xm0 = x0 - pad
        # wordmark baseline y=0; x-height centre at -xh/2; mark centre y = -xh/2 - 4
        cy = -xh / 2 - 6
        tx = 0
        mark = '<g transform="translate(%s %s) scale(%s)">\n%s</g>\n' % (
            num(xm0), num(cy - mh / 2), num(s), group(c1, c2, cn))
        word = '<g transform="translate(%s 0)"><path fill="%s" d="%s"/></g>\n' % (
            num(mh + gap), ct, d)
        top = min(y0, cy - mh / 2) - pad
        bot = max(y1, cy + mh / 2) + pad
        width = mh + gap + (x1 - x0) + 2 * pad
        vbx = "%s %s %s %s" % (num(xm0), num(top), num(width), num(bot - top))
        return svg(round(width), round(bot - top), mark + word, vbx)
    w("lockup.svg", lockup(CREAM, SAGE, TERRA, CREAM))
    w("lockup-light.svg", lockup(INK, FERN, RUST, INK))
    w("lockup-mono-cream.svg", lockup(CREAM, CREAM, CREAM, CREAM))
    w("lockup-mono-ink.svg", lockup(INK, INK, INK, INK))

    # circular variant (Henrik, 2026-12-06: keep both the lens and the circle)
    w("mark-round.svg", svg(128, 128, round_group(CREAM, SAGE, TERRA)))
    w("mark-round-light.svg", svg(128, 128, round_group(INK, FERN, RUST)))
    w("mark-round-mono-cream.svg", svg(128, 128, round_group(CREAM, CREAM, CREAM)))
    w("mark-round-mono-ink.svg", svg(128, 128, round_group(INK, INK, INK)))
    w("lockup-round.svg", lockup(CREAM, SAGE, TERRA, CREAM, round_group))
    w("lockup-round-light.svg", lockup(INK, FERN, RUST, INK, round_group))

    def icon_round(small):
        sc = 0.8 if not small else 0.94
        off = 64 * (1 - sc)
        tile = '<rect width="128" height="128" rx="28" fill="%s"/>\n' % FOREST
        g = '<g transform="translate(%s %s) scale(%s)">\n%s</g>\n' % (
            num(off), num(off), num(sc), round_group(CREAM, SAGE if not small else CREAM, TERRA, small))
        return svg(128, 128, tile + g)
    w("icon-round.svg", icon_round(False))
    w("icon-round-small.svg", icon_round(True))

    # app icon: forest tile, cream mark
    def icon(small):
        sc = 0.78 if not small else 1.0
        off = 64 * (1 - sc)
        tile = '<rect width="128" height="128" rx="28" fill="%s"/>\n' % FOREST
        g = '<g transform="translate(%s %s) scale(%s)">\n%s</g>\n' % (num(off), num(off), num(sc),
                                                                     mark_group(CREAM, SAGE if not small else CREAM, TERRA, small))
        return svg(128, 128, tile + g)
    w("icon.svg", icon(False))
    w("icon-small.svg", icon(True))

    # DM icon
    for k in ("bubble-wave", "bubble-dots", "two-bubbles"):
        (out / "dm-candidates").mkdir(exist_ok=True)
        (out / "dm-candidates" / ("dm-%s.svg" % k)).write_text(dm_svg(k, CREAM))
        (out / "dm-candidates" / ("dm-%s-selected.svg" % k)).write_text(dm_svg(k, INK))
    # the recommended one: cream for the unselected tile, ink for the selected (sage) tile
    w("icon-dm.svg", dm_svg("bubble-wave", CREAM))
    w("icon-dm-selected.svg", dm_svg("bubble-wave", INK))


main()
