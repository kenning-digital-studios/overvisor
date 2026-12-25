# The Overvisor brand

The AGPL covers the code, and the copyright in the logo files as far as there is one. It gives no right to use the
Overvisor name or logo as the name or logo of another product. If you publish a changed version under
a name of your own, set `name` in `site.json`: the console then shows the emblem and your name, never the wordmark. Replace
the files below with yours.

## Logo

The files are in [`docs/brand/`](brand/). The console, the README and the browser tab use these files themselves.

| File | Use |
|---|---|
| `lockup-horizontal.svg`, `lockup-horizontal-on-dark.svg` | emblem and wordmark: headers, the README |
| `lockup-stacked.svg`, `lockup-stacked-on-dark.svg` | the same, for square spaces |
| `emblem.svg`, `emblem-on-dark.svg` | the emblem alone: narrow headers, collapsed states |
| `favicon.svg` | browser tabs. It follows the system's light or dark mode. The same file is `public/favicon.svg` |

The emblem is a hexagon, the O, around a V: a regular hexagon in three pieces, every edge at 60°, with one width for the
bars and one for the gaps. In the `-on-dark` files the wordmark and the hexagon are white. The V always keeps its colours.

**Do** choose the file for the background, and leave clear space around it. **Don't** redraw, recolour, stretch, rotate or
crop it, add a shadow or an outline, or set the wordmark in a font.

## Colours

They are named once, in `src/lib/brand.js`. Use the names (`bg-cobalt`, `dark:bg-surface`), not hex values.

| Colour | Role |
|---|---|
| **Deep Slate** `#1E293B` | primary text on light (`ink`); cards, header and menus on dark (`surface`) |
| **Alabaster** `#F8FAFC` | the page on light (`canvas`) |
| Night `#020617` | the page on dark (`night`), behind the Deep Slate cards |
| **Cobalt** `#2563EB` | the fill of primary buttons and active tabs in both modes, always with white text; links on light (`cobalt`) |
| `#60A5FA` | links, active text and focus rings on dark (`cobalt-soft`) |
| **Cyan** `#06B6D4` | live and telemetry: the Live badge, usage bars and the CPU line, on dark (`cyan`) |
| `#0891B2`, `#0E7490` | the same on light: lines (`cyan-line`) and text (`cyan-deep`) |

Green, amber and red mean healthy, warning and failed. They are never decoration, and cobalt and cyan never mean a state.

**Contrast.** Text needs 4.5:1 against what is behind it; icons with a meaning, chart lines and focus rings need 3:1. Two
pairs of brand colours are too weak for either: cobalt on Deep Slate (2.8:1) and cyan on Alabaster (2.3:1). Use the lighter
or darker shades above instead. The logo is exempt. `src/lib/brand.test.js` measures the pairs; add yours when you add a colour.

## Fonts

- **Inter**, medium and semibold, for navigation, labels and all other text.
- **JetBrains Mono** (`font-mono`) for node names, VM ids, resource metrics and the audit log. Words next to a number stay in Inter.

Both are under the SIL Open Font License and are served by the console itself, never from another host. Of JetBrains Mono only
the upright Latin letters are included, at 94 % size so that they are as tall as Inter's (`src/fonts.css`).
