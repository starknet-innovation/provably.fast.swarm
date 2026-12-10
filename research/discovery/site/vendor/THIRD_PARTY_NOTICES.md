# Third-party notices

The research site uses exact versions pinned in `package-lock.json`. Runtime code is served locally; no third-party code is fetched from a CDN.

## Redistributed in the served browser bundles

`assets/motion-runtime.js`, the home page's animation runtime, and `assets/world-runtime.js`, the research map's renderer, contain code from the packages below. Their license texts are published beside this notice and deployed with the site. This table follows `assets/runtime.manifest.json`, which `site/scripts/build.mjs` writes from rollup's own module list.

| Package | Version | License | Bundle |
|---|---:|---|---|
| `animejs` | 4.5.0 | MIT | `assets/motion-runtime.js` |
| `esm-env` | 1.2.2 | MIT | `assets/motion-runtime.js` |
| `number-flow` | 0.6.2 | MIT | `assets/motion-runtime.js` |
| `three` | 0.186.0 | MIT | `assets/world-runtime.js` |

## Build-time only, not served

| Package | Version | License | Purpose |
|---|---:|---|---|
| `elkjs` | 0.12.0 | EPL-2.0 or GPL-3.0-or-later | deterministic layered graph layout, precomputed into `data/layout.json` |
| `rollup` | 4.63.1 | MIT | local tree-shaken browser build |
| `@rollup/plugin-node-resolve` | 16.0.3 | MIT | local dependency resolution during build |
| `terser` | 5.51.3 | BSD-2-Clause | minifies the two bundles when they are built |
| Anatomy kit (`wheresryan22/anatomy` @ `bc943e4`) | n/a | MIT | renders the season-1 report figures to SVG at build time (`vendor/anatomy/`); the report generator copies `iso.css`, its licence and, for live figures, `iso-kit.mjs`, `lathe.mjs` and `tube.mjs` into `retrospective/season-1/report/anatomy/`, which ships only with the report |

Their license texts are retained beside this notice but are not deployed, because that code is never served to a browser.
