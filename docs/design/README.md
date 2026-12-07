# Harmony design system

Source of truth for colours, type, spacing and the brand: [`tokens.json`](tokens.json). Run
`python3 docs/design/gen_tokens.py` to regenerate [`tokens.css`](tokens.css) (CSS custom properties for
the web client, dark by default, `[data-theme="light"]` for light) and to check every contrast pair
below (it exits non-zero if one drops under its minimum). `--readme` refreshes the contrast table in
this file. Desktop (iced) and Android read the same JSON. The logo files are in
[`assets/brand/`](../../assets/brand/), built by `scripts/brand-build.py`. Previews are in
[`previews/`](previews/).

## Principles

Drawn from the moodboard (`kanban/harmony/assets/moodboard-2026-12-06.png` in the agent workspace;
the board is a reference only and nothing from it is shipped).

1. **Balance.** Weight is spread, not stacked: one accent at a time, generous space, symmetrical
   marks (the logo is mirror symmetric). Don't fill a screen with panels of equal loudness.
2. **Resonance.** Two things answering each other: two nodes joined by a wave. Use paired shapes,
   echoes and repeated lines (rings, waves, a second harmonic) as the one recurring motif.
3. **Hairline line-art on dark ground.** Fine 1 to 1.5 px strokes, round caps, no heavy fills, like
   the scientific illustrations on the board. Depth comes from lightness steps and hairline borders,
   not drop shadows.
4. **Calm and organic.** Forest, moss and sage with cream text and one warm terracotta for the thing
   that needs attention. Colour is quiet by default; terracotta means "look here" (mentions, unread,
   the call to action) and is never used for decoration.
5. **Readable first.** Every text pair meets WCAG AA (table below). State is never colour alone
   (presence dots also differ in shape, see below).

## Palette

Sampled swatches from the board (first ten) and tints/shades derived from them. Full sheet:
[`previews/palette.png`](previews/palette.png).

| Name | Hex | Role |
|---|---|---|
| ink | `#131418` | darkest ground, rail (dark), text on light |
| charcoal | `#2b3131` | raised surfaces, chips |
| forest | `#2a3c30` | rail (light theme), app icon tile |
| moss | `#3d5547` | selected rows (dark) |
| sage | `#a5ca99` | primary accent, links, own presence (dark) |
| olive | `#302d1e` | code blocks (dark) |
| terracotta | `#e3906b` | call to action, mentions, unread |
| cream | `#f1debe` | text on dark, paper |
| mist | `#f1f7f7` | main background (light) |
| mint | `#ddf8e2` | board background; tint source for light sidebar (`dew`) |

Derived (see `tokens.json` for all): `night #1b1f1f` main (dark), `pine #1e2b23` sidebar (dark), `well
#16191a` inputs (dark), `moss-dim #32493b` hover (dark), `cream-muted #cfc4ad`, `cream-faint #9a9585`,
`rose #e5848a` danger (dark), `leaf #86d391` online, `amber #e6b85c` idle, `stone #8a948e` offline;
light: `fern #2c6a49` accent, `rust #a3441f` terracotta as text, `brick #b3363d` danger, `paper
#faf3e3`, `dew #e2eee5`.

### Roles and the desktop theme

Every role exists in both themes (`themes.dark` / `themes.light` in the JSON, CSS `--h-<role>`).
Wave 2 re-themes `crates/harmony-desktop/src/theme.rs` by replacing constants with the role below.
The desktop will need a `Theme`-dependent lookup (a `Tokens` struct per theme) instead of `const`s.

| Role (CSS `--h-...`) | Dark | Light | `theme.rs` today |
|---|---|---|---|
| `bg-rail` | ink | forest | `BG_RAIL` |
| `bg-sidebar` | pine | dew | `BG_SIDEBAR` (also `card`, `reply_bar` fill) |
| `bg-main` | night | mist | `BG_MAIN`, `app_theme().background` |
| `bg-panel` | well | white | `BG_PANEL` (input background) |
| `bg-raised` | charcoal | paper | `BG_RAISED` (chip, secondary button, editor; card border) |
| `bg-hover` | moss-dim | dew-hover | `BG_HOVER` (`flat` hover) |
| `bg-selected` | moss | dew-selected | `BG_SELECTED` (`flat` selected, chip border, secondary hover) |
| `bg-code` | olive | paper-dim | new (code blocks) |
| `scrim` | black 65% | ink 65% | `scrim` |
| `text` | cream | ink | `TEXT`, `Palette.text` |
| `text-muted` | cream-muted | ink-muted | `TEXT_MUTED` |
| `text-faint` | cream-faint | ink-faint | `TEXT_FAINT` (disabled only, 3:1) |
| `text-on-accent` | ink | white | `Color::WHITE` in `primary`, rail icon |
| `text-link` | sage | fern | new |
| `border` / `border-strong` | cream 14% / 45% | ink 14% / 52% | card/chip/input borders; `border-strong` for input outlines |
| `accent` (+ `-hover`, `-pressed`, `-subtle`) | sage | fern | `accent()`, `primary` (replaces the `* 0.9` hover) |
| `cta` (+ `-hover`, `-pressed`), `text-on-cta`, `text-cta` | terracotta | terracotta / rust text | new (unread badge, mention) |
| `mention-bg` | terracotta 16% | terracotta 24% | new |
| `danger` (+ hover, pressed), `text-on-danger` | rose, ink text | brick, white text | `DANGER`, `danger` (replaces `0xc9505a`) |
| `success`, `warning` | leaf, amber | leaf-dark, amber-dark | `SUCCESS`, `WARNING` |
| `presence-online/idle/dnd/offline` | leaf, amber, rose, stone | leaf-dark, amber-dark, brick, stone-dark | `presence_color` |
| `focus-ring` | sage | fern | focused `input`/`editor` border |
| `shadow-1..3` | black 40/45/55% | ink 15/18/25% | popovers only, none in iced today |

Further mapping:
- `ACCENTS` (5 user accents) becomes the `accents` list: Sage, Terracotta, Dusk, Lilac, Ochre, each with
  a dark and a light value. Default is Sage. Button text on every option passes 4.5:1 (table).
- `avatar_color` palette becomes the `avatar` list (8 colours, all take ink initials, 4.5:1).
- The rail stays dark in both themes: `rail.icon` / `rail.icon-hover` / `rail.icon-selected-*` are
  theme independent. In `rail()` the selected tile is `accent` sage with ink icon (the DM icon has a
  matching `icon-dm-selected.svg`), the idle tile `bg-raised`.
- `app_theme()`: `Palette { background: bg-main, text, primary: accent, success, warning, danger }`.
- Presence is shape plus colour: online filled dot, idle crescent, dnd dot with a bar, offline hollow
  ring (hairline). The desktop currently uses plain dots, so wave 2 should add the shapes.

### Contrast

WCAG 2.x relative-luminance ratios, computed by `gen_tokens.py` from the tokens (translucent roles
are composited over the background they sit on, written `role@background`). Body text needs 4.5,
large text and graphics 3. Everything below passes, and the script fails the build if it doesn't.

Pairs that failed on the first draft and were fixed: dark `text-muted` on `bg-selected` (4.13, so
`cream-muted` went from `#c3b8a2` to `#cfc4ad`); dark and light input outline `border-strong` (2.37 and
2.22, alpha raised to 45% and 52%); light `presence-idle` (1.55, so it uses `amber-dark`).
Sage as text on a light ground would also fail (about 1.7), which is why light uses `fern` for
links and accent, and `rust` for terracotta text.

<!-- contrast:start -->
| Theme | Foreground | Background | Ratio | Needs | Use |
|---|---|---|---|---|---|
| dark | `text` | `bg-main` | 12.62 | 4.5 | Chat body text |
| dark | `text` | `bg-sidebar` | 11.18 | 4.5 | Channel names |
| dark | `text` | `bg-panel` | 13.41 | 4.5 | Input text |
| dark | `text` | `bg-raised` | 10.04 | 4.5 | Cards, chips |
| dark | `text` | `bg-hover` | 7.40 | 4.5 | Hovered row |
| dark | `text` | `bg-selected` | 6.15 | 4.5 | Selected row |
| dark | `text` | `bg-code` | 10.48 | 4.5 | Code blocks |
| dark | `text` | `mention-bg@bg-main` | 9.60 | 4.5 | Mentioned message |
| dark | `text-muted` | `bg-main` | 9.63 | 4.5 | Timestamps, secondary text |
| dark | `text-muted` | `bg-sidebar` | 8.53 | 4.5 | Idle channel names |
| dark | `text-muted` | `bg-panel` | 10.23 | 4.5 | Placeholders |
| dark | `text-muted` | `bg-raised` | 7.66 | 4.5 | Secondary text in cards |
| dark | `text-muted` | `bg-hover` | 5.65 | 4.5 | Hovered idle row |
| dark | `text-muted` | `bg-selected` | 4.69 | 4.5 | Selected row, secondary |
| dark | `text-faint` | `bg-main` | 5.55 | 3.0 | Disabled text, decorative hints (not body) |
| dark | `text-faint` | `bg-sidebar` | 4.92 | 3.0 | Disabled text |
| dark | `text-link` | `bg-main` | 9.12 | 4.5 | Links |
| dark | `text-link` | `bg-raised` | 7.25 | 4.5 | Links in cards |
| dark | `text-link` | `bg-sidebar` | 8.08 | 4.5 | Links in sidebar |
| dark | `text-on-accent` | `accent` | 10.09 | 4.5 | Primary button |
| dark | `text-on-accent` | `accent-hover` | 11.80 | 4.5 | Primary button hover |
| dark | `text-on-accent` | `accent-pressed` | 8.26 | 4.5 | Primary button pressed |
| dark | `text-on-cta` | `cta` | 7.42 | 4.5 | Call to action button |
| dark | `text-on-cta` | `cta-hover` | 8.70 | 4.5 | CTA hover |
| dark | `text-on-cta` | `cta-pressed` | 5.88 | 4.5 | CTA pressed |
| dark | `text-cta` | `bg-main` | 6.71 | 4.5 | Unread count, mention text |
| dark | `text-cta` | `bg-sidebar` | 5.94 | 4.5 | Unread count in sidebar |
| dark | `text-on-danger` | `danger` | 7.01 | 4.5 | Destructive button |
| dark | `text-on-danger` | `danger-hover` | 8.55 | 4.5 | Destructive hover |
| dark | `text-on-danger` | `danger-pressed` | 5.24 | 4.5 | Destructive pressed |
| dark | `danger` | `bg-main` | 6.34 | 4.5 | Error text |
| dark | `success` | `bg-main` | 9.30 | 4.5 | Success text |
| dark | `warning` | `bg-main` | 9.01 | 4.5 | Warning text |
| dark | `presence-online` | `bg-sidebar` | 8.24 | 3.0 | Presence dot (graphic) |
| dark | `presence-idle` | `bg-sidebar` | 7.98 | 3.0 | Presence dot (graphic) |
| dark | `presence-dnd` | `bg-sidebar` | 5.61 | 3.0 | Presence dot (graphic) |
| dark | `presence-offline` | `bg-sidebar` | 4.71 | 3.0 | Presence dot (graphic) |
| dark | `presence-online` | `bg-main` | 9.30 | 3.0 | Presence dot (graphic) |
| dark | `presence-idle` | `bg-main` | 9.01 | 3.0 | Presence dot (graphic) |
| dark | `presence-dnd` | `bg-main` | 6.34 | 3.0 | Presence dot (graphic) |
| dark | `presence-offline` | `bg-main` | 5.31 | 3.0 | Presence dot (graphic) |
| dark | `border-strong@bg-main` | `bg-main` | 3.64 | 3.0 | Input outline, focus-less control boundary |
| dark | `focus-ring` | `bg-main` | 9.12 | 3.0 | Focus ring |
| dark | `focus-ring` | `bg-sidebar` | 8.08 | 3.0 | Focus ring in sidebar |
| dark | `focus-ring` | `bg-raised` | 7.25 | 3.0 | Focus ring on cards |
| dark | `rail.icon` | `bg-rail` | 10.65 | 4.5 | Rail icon (both themes) |
| dark | `rail.icon-hover` | `bg-rail` | 13.96 | 4.5 | Rail icon hover |
| dark | `rail.icon-selected-fg` | `rail.icon-selected-bg` | 10.09 | 4.5 | Selected rail icon |
| light | `text` | `bg-main` | 16.99 | 4.5 | Chat body text |
| light | `text` | `bg-sidebar` | 15.42 | 4.5 | Channel names |
| light | `text` | `bg-panel` | 18.18 | 4.5 | Input text |
| light | `text` | `bg-raised` | 16.65 | 4.5 | Cards, chips |
| light | `text` | `bg-hover` | 14.07 | 4.5 | Hovered row |
| light | `text` | `bg-selected` | 12.57 | 4.5 | Selected row |
| light | `text` | `bg-code` | 14.83 | 4.5 | Code blocks |
| light | `text` | `mention-bg@bg-main` | 14.07 | 4.5 | Mentioned message |
| light | `text-muted` | `bg-main` | 8.36 | 4.5 | Timestamps, secondary text |
| light | `text-muted` | `bg-sidebar` | 7.59 | 4.5 | Idle channel names |
| light | `text-muted` | `bg-panel` | 8.94 | 4.5 | Placeholders |
| light | `text-muted` | `bg-raised` | 8.19 | 4.5 | Secondary text in cards |
| light | `text-muted` | `bg-hover` | 6.92 | 4.5 | Hovered idle row |
| light | `text-muted` | `bg-selected` | 6.18 | 4.5 | Selected row, secondary |
| light | `text-faint` | `bg-main` | 5.19 | 3.0 | Disabled text, decorative hints (not body) |
| light | `text-faint` | `bg-sidebar` | 4.71 | 3.0 | Disabled text |
| light | `text-link` | `bg-main` | 5.94 | 4.5 | Links |
| light | `text-link` | `bg-raised` | 5.82 | 4.5 | Links in cards |
| light | `text-link` | `bg-sidebar` | 5.39 | 4.5 | Links in sidebar |
| light | `text-on-accent` | `accent` | 6.35 | 4.5 | Primary button |
| light | `text-on-accent` | `accent-hover` | 8.17 | 4.5 | Primary button hover |
| light | `text-on-accent` | `accent-pressed` | 9.97 | 4.5 | Primary button pressed |
| light | `text-on-cta` | `cta` | 7.42 | 4.5 | Call to action button |
| light | `text-on-cta` | `cta-hover` | 8.70 | 4.5 | CTA hover |
| light | `text-on-cta` | `cta-pressed` | 5.88 | 4.5 | CTA pressed |
| light | `text-cta` | `bg-main` | 5.70 | 4.5 | Unread count, mention text |
| light | `text-cta` | `bg-sidebar` | 5.17 | 4.5 | Unread count in sidebar |
| light | `text-on-danger` | `danger` | 5.91 | 4.5 | Destructive button |
| light | `text-on-danger` | `danger-hover` | 7.46 | 4.5 | Destructive hover |
| light | `text-on-danger` | `danger-pressed` | 9.28 | 4.5 | Destructive pressed |
| light | `danger` | `bg-main` | 5.52 | 4.5 | Error text |
| light | `success` | `bg-main` | 4.96 | 4.5 | Success text |
| light | `warning` | `bg-main` | 5.47 | 4.5 | Warning text |
| light | `presence-online` | `bg-sidebar` | 4.50 | 3.0 | Presence dot (graphic) |
| light | `presence-idle` | `bg-sidebar` | 4.97 | 3.0 | Presence dot (graphic) |
| light | `presence-dnd` | `bg-sidebar` | 5.01 | 3.0 | Presence dot (graphic) |
| light | `presence-offline` | `bg-sidebar` | 4.05 | 3.0 | Presence dot (graphic) |
| light | `presence-online` | `bg-main` | 4.96 | 3.0 | Presence dot (graphic) |
| light | `presence-idle` | `bg-main` | 5.47 | 3.0 | Presence dot (graphic) |
| light | `presence-dnd` | `bg-main` | 5.52 | 3.0 | Presence dot (graphic) |
| light | `presence-offline` | `bg-main` | 4.47 | 3.0 | Presence dot (graphic) |
| light | `border-strong@bg-main` | `bg-main` | 3.63 | 3.0 | Input outline, focus-less control boundary |
| light | `focus-ring` | `bg-main` | 5.94 | 3.0 | Focus ring |
| light | `focus-ring` | `bg-sidebar` | 5.39 | 3.0 | Focus ring in sidebar |
| light | `focus-ring` | `bg-raised` | 5.82 | 3.0 | Focus ring on cards |
| light | `rail.icon` | `bg-rail` | 6.80 | 4.5 | Rail icon (both themes) |
| light | `rail.icon-hover` | `bg-rail` | 8.91 | 4.5 | Rail icon hover |
| light | `rail.icon-selected-fg` | `rail.icon-selected-bg` | 10.09 | 4.5 | Selected rail icon |
| dark | `accent Sage` | `bg-main` | 9.12 | 3.0 | User accent as graphic/focus |
| dark | `text-on-accent` | `accent Sage` | 10.09 | 4.5 | Button text on user accent |
| dark | `accent Terracotta` | `bg-main` | 6.71 | 3.0 | User accent as graphic/focus |
| dark | `text-on-accent` | `accent Terracotta` | 7.42 | 4.5 | Button text on user accent |
| dark | `accent Dusk` | `bg-main` | 7.71 | 3.0 | User accent as graphic/focus |
| dark | `text-on-accent` | `accent Dusk` | 8.53 | 4.5 | Button text on user accent |
| dark | `accent Lilac` | `bg-main` | 7.68 | 3.0 | User accent as graphic/focus |
| dark | `text-on-accent` | `accent Lilac` | 8.50 | 4.5 | Button text on user accent |
| dark | `accent Ochre` | `bg-main` | 8.57 | 3.0 | User accent as graphic/focus |
| dark | `text-on-accent` | `accent Ochre` | 9.48 | 4.5 | Button text on user accent |
| light | `accent Sage` | `bg-main` | 5.94 | 3.0 | User accent as graphic/focus |
| light | `text-on-accent` | `accent Sage` | 6.35 | 4.5 | Button text on user accent |
| light | `accent Terracotta` | `bg-main` | 5.70 | 3.0 | User accent as graphic/focus |
| light | `text-on-accent` | `accent Terracotta` | 6.09 | 4.5 | Button text on user accent |
| light | `accent Dusk` | `bg-main` | 5.87 | 3.0 | User accent as graphic/focus |
| light | `text-on-accent` | `accent Dusk` | 6.28 | 4.5 | Button text on user accent |
| light | `accent Lilac` | `bg-main` | 5.95 | 3.0 | User accent as graphic/focus |
| light | `text-on-accent` | `accent Lilac` | 6.36 | 4.5 | Button text on user accent |
| light | `accent Ochre` | `bg-main` | 5.81 | 3.0 | User accent as graphic/focus |
| light | `text-on-accent` | `accent Ochre` | 6.22 | 4.5 | Button text on user accent |
| both | `ink` | `avatar 1` | 10.09 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 2` | 7.42 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 3` | 13.96 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 4` | 8.53 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 5` | 8.50 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 6` | 7.68 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 7` | 9.48 | 4.5 | Initial on avatar |
| both | `ink` | `avatar 8` | 9.56 | 4.5 | Initial on avatar |
<!-- contrast:end -->

## Type

- **Serif: Newsreader** (SIL OFL 1.1, Production Type for Google Fonts) for the wordmark, headings,
  empty states and the login screen. Compared with Fraunces, Literata and Source Serif 4: Newsreader
  is the closest match to the board's "harmony" (sharp, bookish, moderate contrast, ball terminal on
  the y) in regular, bold and italic. Fraunces is too soft and quirky, Literata too wide and
  sturdy, Source Serif 4 is fine but generic. Newsreader has an optical-size axis (6 to 72), so
  display sizes get fine hairlines and small sizes stay sturdy. Use weights 400 and 500 for
  headings, italic for emphasis and quotes, bold sparingly.
- **Sans: Inter** (OFL 1.1) for UI and chat text. It was designed for screens, has tabular figures,
  and covers Latin, Cyrillic, Greek and Vietnamese (about 2800 glyphs), which matters for a federated
  chat. Atkinson Hyperlegible is more distinctive for low vision, but the original has no Cyrillic
  or Greek. Inter is also what most users' eyes already read as "chat".
- Mono: system monospace (`ui-monospace`, then JetBrains Mono, Menlo, Consolas).
- Delivery: iced and cosmic-text handle variable fonts poorly, so the desktop should embed static
  instances (Newsreader Regular, Italic, Medium; Inter Regular, Medium, SemiBold) made with
  `fontTools.varLib.instancer`; the web client can load the variable files. Fonts aren't committed
  yet: the wordmark is outlined, and the desktop adds the files in wave 2 with their OFL texts
  (`assets/fonts/`, plus a `REUSE.toml` entry with the OFL-1.1 licence).

Scale (px, size / line height). Tokens `--h-text-<name>-*`:

| Name | Size / line | Weight | Family | Use |
|---|---|---|---|---|
| caption | 12 / 16 | 400 | sans | timestamps, badges |
| small | 13 / 18 | 400 | sans | secondary text, sidebar |
| label | 14 / 20 | 500 | sans | buttons, labels |
| body | 15 / 22 | 400 | sans | chat messages |
| title | 17 / 24 | 600 | sans | channel header |
| heading | 22 / 28 | 500 | serif | dialogs, settings sections |
| headline | 28 / 34 | 500 | serif | empty states |
| display | 38 / 44 | 400 | serif | login, onboarding |
| hero | 52 / 58 | 400 | serif | splash |

## Spacing, radii, lines, elevation, motion

- **Spacing** (4 px base): 2, 4, 8, 12, 16, 24, 32, 48, 64 (`--h-space-1..9`).
- **Radii**: xs 4 (badges), sm 6, md 8 (buttons, inputs: today's 8), lg 12 (cards: today's 12), xl 16,
  full for avatars and presence dots. Rail tile: round (24) idle, 14 when selected or hovered.
- **Line weights**: hairline 1 px (borders, dividers, art), line 1.5 px (icons, focus ring), strong 2 px
  (selected underline). Never thicker for decoration.
- **Elevation**: flat by default. Layers are told apart by lightness steps (`bg-main` below
  `bg-raised`) and a hairline `border`. Shadows only for floating things (menus `shadow-1`, popovers
  `shadow-2`, modals `shadow-3` over the `scrim`).
- **Motion**: durations instant 80, fast 140, base 220, slow 360 ms; `breathe` 2400 ms for ambient
  loops (typing, connecting) using the sine-like `wave` easing. `standard` easing for movement,
  `enter` decelerates, `exit` accelerates. Hover and press feedback are colour only, 80 to 140 ms.
  Everything is 0 ms under `prefers-reduced-motion` (`tokens.css` does this).

## Logo

Original work, not traced from the board. All files in `assets/brand/`, generated by
`scripts/brand-build.py` (the wordmark is converted to outlines, no font needed at run time).

Concepts considered (the sheet is only a sketch, it is not committed):
- A. Two interlocking double rings: pleasant, but looks like a generic "overlap" or Olympic-ish logo and has no motion.
- B. **Standing wave between two nodes**: the fundamental and the second harmonic of a string
  fixed at both ends. Mirror symmetric (balance), two answering nodes (resonance, two people),
  hairline line-art like the board's harmonic diagrams.
- C. Concentric resonance rings from two foci: close to the board's overlapping-rings photograph,
  too dense below 48 px.

**Chosen: B.** The mark is two cream lobes (fundamental) crossed by a sage second harmonic, with a
terracotta node at each end. The wordmark is Newsreader Regular, lowercase, +1.2% tracking.

The inner wave runs node to node but stays inside the outer line all the way: it follows
`y = a · sin(2t) · sin(t)^k`, so it leaves each node flatter than the outer line and the two
strokes meet only under the node dots.

**Two shapes, both official (Henrik, 2026-12-06):** the lens (two arcs) and the circle (the outer
line is a full circle through the two nodes). Use the lens in the wordmark lockup by default and the
circle where a round shape fits better (avatars, round badges, the rail, favicons); either may be
used anywhere.

| File | Use |
|---|---|
| `mark.svg`, `mark-light.svg` | colour mark for dark / light grounds |
| `mark-mono-cream.svg`, `mark-mono-ink.svg` | one colour |
| `wordmark.svg`, `wordmark-light.svg` | outlined "harmony" (cream / ink) |
| `lockup.svg`, `lockup-light.svg` | mark + wordmark, colour |
| `lockup-mono-cream.svg`, `lockup-mono-ink.svg` | one colour |
| `icon.svg` | app icon, forest rounded tile, for 64 px and up |
| `icon-small.svg` | app icon for 16 to 48 px: thicker strokes, bigger nodes, taller lobes |
| `mark-round.svg`, `mark-round-light.svg`, `mark-round-mono-cream.svg`, `mark-round-mono-ink.svg` | circular mark |
| `lockup-round.svg`, `lockup-round-light.svg` | circular mark + wordmark |
| `icon-round.svg`, `icon-round-small.svg` | circular app icon, 64 px and up / 16 to 48 px |
| `png/icon-round-{512,1024}.png`, `png/mark-round-{512,1024}.png` | PNG renders of the circular icon and mark (transparent background) |

Rules: clear space around the lockup is one x-height of the wordmark; minimum mark size 16 px (use
`icon-small.svg`), lockup 96 px wide; on photos use a mono version; never recolour the nodes away
from terracotta/rust and never add shadows or outlines. Licence: Apache-2.0 OR MIT, like the
project libraries (SPDX headers inside each SVG). That doesn't grant use of the name or logo to
imply endorsement; a separate trademark note can be added later.

## Icons

For the rail and later UI icons, so they all match the moodboard line-art:
- 24 x 24 grid with 2 px padding (live area 20 x 20); drawn at 24, shown at 20 to 28 (28 in the
  48 px rail tile).
- Stroke 1.5 on the grid, `stroke-linecap="round"`, `stroke-linejoin="round"`, no fills (the one
  exception: a 2.25 dot for dots); no stroke-scaling tricks.
- Corner radius 3.5 to 4.5 for containers. One motif at most per icon: the standing wave (one
  period, `q 2.25 -3.5 4.5 0 t 4.5 0`) is the house detail, used where an icon needs a brand echo.
- Colour: `text-muted`/cream on idle tiles, hover `text`, selected: ink on a sage tile. Light
  theme keeps the dark rail, so the same files work.
- Test for every icon: shown alone at 24 px with no label, does it say what it is?

**DM / home icon** (`assets/brand/icon-dm.svg`, selected `icon-dm-selected.svg`): a speech bubble
with the wave inside. Recognisability beat abstraction. Candidates in
`assets/brand/dm-candidates/` and `previews/dm-candidates.png`: `bubble-wave` (recommended: reads as
"message" at once, carries the brand wave), `bubble-dots` (most generic, reads as "typing"), and
`two-bubbles` (best for "conversation" but busy at 24 px). Previews on the rail colour: `previews/rail-dm-1x.png`,
`previews/rail-dm-2x.png`.

## Previews

`previews/icon-sizes.png` and `icon-small-zoom.png` (16/32/48/256 px), `lockup-dark.png`,
`lockup-light.png`, `lockup-mono.png`, `palette.png`, `dm-candidates.png`, `rail-dm-1x.png`,
`rail-dm-2x.png`. Rendered with cairosvg from the SVGs (scratch tool, not committed).
