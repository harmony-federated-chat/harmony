#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Generate tokens.css from tokens.json and check WCAG contrast.

Usage:
  python3 gen_tokens.py            write tokens.css, fail if a contrast pair is below its minimum
  python3 gen_tokens.py --table    also print the contrast table as Markdown
  python3 gen_tokens.py --readme   rewrite the contrast table inside README.md (between markers)
  python3 gen_tokens.py --palette-svg FILE   write a palette sheet (for previews)
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
T = json.loads((HERE / "tokens.json").read_text())
PAL = T["palette"]


def resolve(v):
    return PAL.get(v, v)


def rgba(h):
    h = h.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    a = int(h[6:8], 16) / 255 if len(h) == 8 else 1.0
    return r, g, b, a


def over(fg, bg):
    r, g, b, a = rgba(fg)
    br, bgc, bb, _ = rgba(bg)
    return tuple(round(a * x + (1 - a) * y) for x, y in ((r, br), (g, bgc), (b, bb)))


def lum(rgb):
    def ch(c):
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = rgb
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def ratio(a, b):
    la, lb = lum(a), lum(b)
    if la < lb:
        la, lb = lb, la
    return (la + 0.05) / (lb + 0.05)


def color_of(theme, name):
    if name.startswith("rail."):
        return resolve(T["rail"][name[5:]])
    return resolve(T["themes"][theme][name])


def solid(theme, name, backdrop):
    """Colour as RGB. `name@backdrop` composites a translucent role over another role."""
    if "@" in name:
        n, b = name.split("@")
        return over(color_of(theme, n), "#%02x%02x%02x" % solid(theme, b, None))
    c = color_of(theme, name)
    return over(c, "#%02x%02x%02x" % backdrop) if len(c.lstrip("#")) == 8 and backdrop else rgba(c)[:3]


def rows():
    out = []
    for theme in ("dark", "light"):
        for p in T["contrast"] + T["contrast-fixed"]:
            if "themes" in p and theme not in p["themes"]:
                continue
            bg = solid(theme, p["bg"], None)
            fg = solid(theme, p["fg"], bg)
            out.append((theme, p, ratio(fg, bg)))
    # accent options: link/accent as text on the main background, and on-accent text
    for theme in ("dark", "light"):
        bg = solid(theme, "bg-main", None)
        for a in T["accents"]:
            c = rgba(a[theme])[:3]
            out.append((theme, {"fg": "accent " + a["name"], "bg": "bg-main", "min": 3,
                                "use": "User accent as graphic/focus"}, ratio(c, bg)))
            on = rgba(resolve("ink" if theme == "dark" else "white"))[:3]
            out.append((theme, {"fg": "text-on-accent", "bg": "accent " + a["name"], "min": 4.5,
                                "use": "Button text on user accent"}, ratio(on, c)))
    ink = rgba(PAL["ink"])[:3]
    for i, h in enumerate(T["avatar"]):
        out.append(("both", {"fg": "ink", "bg": "avatar %d" % (i + 1), "min": 4.5,
                             "use": "Initial on avatar"}, ratio(ink, rgba(h)[:3])))
    return out


def table(rs):
    lines = ["| Theme | Foreground | Background | Ratio | Needs | Use |", "|---|---|---|---|---|---|"]
    for theme, p, r in rs:
        ok = "" if r >= p["min"] else " FAIL"
        lines.append("| %s | `%s` | `%s` | %.2f | %.1f | %s%s |" % (theme, p["fg"], p["bg"], r, p["min"], p["use"], ok))
    return "\n".join(lines)


def css():
    o = ["/* SPDX-FileCopyright" "Text: 2026 Harmony contributors */",
         "/* SPDX-License-" "Identifier: Apache-2.0 OR MIT */",
         "/* Generated from tokens.json by gen_tokens.py. Do not edit. */",
         "", ":root {"]
    f = T["font"]
    o += ["  --h-font-serif: %s;" % f["serif-stack"], "  --h-font-sans: %s;" % f["sans-stack"],
          "  --h-font-mono: %s;" % f["mono"]]
    for k, v in T["type"].items():
        o += ["  --h-text-%s-size: %spx;" % (k, v["size"]), "  --h-text-%s-line: %spx;" % (k, v["line"]),
              "  --h-text-%s-weight: %s;" % (k, v["weight"]),
              "  --h-text-%s-family: var(--h-font-%s);" % (k, v["family"])]
    for k, v in T["space"].items():
        o.append("  --h-space-%s: %spx;" % (k, v))
    for k, v in T["radius"].items():
        o.append("  --h-radius-%s: %spx;" % (k, v))
    for k, v in T["stroke"].items():
        o.append("  --h-stroke-%s: %spx;" % (k, v))
    for k, v in T["motion"]["duration"].items():
        o.append("  --h-duration-%s: %sms;" % (k, v))
    for k, v in T["motion"]["easing"].items():
        o.append("  --h-ease-%s: %s;" % (k, v))
    for k, v in T["rail"].items():
        if k != "note":
            o.append("  --h-rail-%s: %s;" % (k, resolve(v)))
    for i, h in enumerate(T["avatar"]):
        o.append("  --h-avatar-%d: %s;" % (i + 1, h))
    o.append("}\n")

    def theme_block(sel, theme, extra=()):
        b = [sel + " {", "  color-scheme: %s;" % theme]
        for k, v in T["themes"][theme].items():
            b.append("  --h-%s: %s;" % (k, resolve(v)))
        for i, a in enumerate(T["accents"]):
            b.append("  --h-accent-option-%d: %s;" % (i + 1, a[theme]))
        return b + ["}\n"]
    o += theme_block(":root,\n:root[data-theme=\"dark\"],\n[data-theme=\"dark\"]", "dark")
    o += theme_block(":root[data-theme=\"light\"],\n[data-theme=\"light\"]", "light")
    o += ["@media (prefers-reduced-motion: reduce) {", "  :root {"]
    o += ["    --h-duration-%s: 0ms;" % k for k in T["motion"]["duration"]]
    o += ["  }", "}", ""]
    return "\n".join(o)


def palette_svg(path):
    names = list(PAL)
    cols, w, h = 8, 150, 92
    rowsn = (len(names) + cols - 1) // cols
    s = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" font-family="sans-serif" font-size="12">'
         % (cols * w + 20, rowsn * h + 20), '<rect width="100%" height="100%" fill="#444"/>']
    for i, n in enumerate(names):
        x, y = 10 + (i % cols) * w, 10 + (i // cols) * h
        c = PAL[n]
        dark = lum(rgba(c)[:3]) < 0.3
        s.append('<rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="%s" stroke="#ffffff40"/>' % (x, y, w - 8, h - 8, c))
        s.append('<text x="%d" y="%d" fill="%s">%s</text>' % (x + 8, y + 22, "#f1debe" if dark else "#131418", n))
        s.append('<text x="%d" y="%d" fill="%s">%s</text>' % (x + 8, y + 40, "#f1debe" if dark else "#131418", c))
    s.append("</svg>")
    Path(path).write_text("\n".join(s))


def main():
    a = sys.argv[1:]
    (HERE / "tokens.css").write_text(css())
    rs = rows()
    bad = [(t, p, r) for t, p, r in rs if r < p["min"]]
    for t, p, r in bad:
        print("FAIL %s %s on %s: %.2f < %.1f" % (t, p["fg"], p["bg"], r, p["min"]), file=sys.stderr)
    if "--table" in a:
        print(table(rs))
    if "--readme" in a:
        rd = HERE / "README.md"
        txt = rd.read_text()
        s, e = "<!-- contrast:start -->", "<!-- contrast:end -->"
        i, j = txt.index(s) + len(s), txt.index(e)
        rd.write_text(txt[:i] + "\n" + table(rs) + "\n" + txt[j:])
    if "--palette-svg" in a:
        palette_svg(a[a.index("--palette-svg") + 1])
    print("%d pairs checked, %d below minimum" % (len(rs), len(bad)))
    return 1 if bad else 0


sys.exit(main())
