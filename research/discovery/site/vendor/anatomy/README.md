# Anatomy kit (vendored)

Files copied unmodified from https://github.com/wheresryan22/anatomy at commit
`bc943e40c59998be5da61f9d39c6a983b1116099` (`kit/`), under the MIT licence in
`../ANATOMY-LICENSE`. Zero dependencies; Node built-ins only.

The season-1 report figures in `src/retrospective/figures/` import these files at
build time to draw static SVG; `audit.mjs` and `lathe.mjs` also order and shape
parts there. `vendor/` itself never deploys. The report generator copies what the
page needs beside it, in `retrospective/season-1/report/anatomy/`: `iso.css` (and the
licence) whenever a figure is shown, and `iso-kit.mjs`, `lathe.mjs` and `tube.mjs`
when a figure ships a live script.
