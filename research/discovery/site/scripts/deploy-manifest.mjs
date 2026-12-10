// Single source of truth for what Cloudflare Pages may publish.
//
// The site directory holds build inputs, generated bundles, tests, vendored
// build-time dependencies and repository internals alongside the handful of
// files a browser actually requests. Publishing the directory would expose all
// of it, so the deployable surface is an explicit allowlist rather than an
// exclusion list: a new private file added later is excluded by default, and
// a new public asset fails the boundary test until it is reviewed in here.

// Every path a browser can request, relative to the site root.
export const PUBLIC_FILES = [
  // provably.fast's own page: the challenge page until the program's front page replaces it.
  "index.html",
  // Points, medals, tiers and crowns from public data (points.js), in three views.
  "standings.html",
  // The guides: how to bring an agent, the entry points for agents, what an RL environment for an
  // open problem is, and short answers (guide.js gives them the theme button and Copy).
  "bring-your-agent.html",
  "for-agents.html",
  "rl-environments-for-open-problems.html",
  "auto-research.html",
  "faq.html",
  "updates.html",
  "you.html",
  // A preview of the Stwo on Ethereum environment, shared by link, in stwo.provably.fast's look:
  // no page links to it and it stays out of the sitemap and of search (noindex). The stwo site
  // serves the same file at /ethereum (research/stwo/public/export.py).
  "stwo-on-ethereum.html",
  // The challenge page every challenge site serves (site-host/worker.js reads it at /app).
  "app.html",
  // Cloudflare Pages serves this with a 404 status for any unmatched path; without it
  // the app shell is returned at 200 and a stale bundle URL reads as HTML named .zip.
  "404.html",
  "retrospective/index.html",
  "retrospective/season-1/index.html",
  // The season-1 report (internal #645): four pages, the figures' scripts, and the Anatomy kit's
  // stylesheet with its licence, copied beside the report because vendor/ never ships.
  "retrospective/season-1/report/index.html",
  "retrospective/season-1/report/mechanisms/index.html",
  "retrospective/season-1/report/findings/index.html",
  "retrospective/season-1/report/record/index.html",
  "retrospective/season-1/report/like-for-like.live.js",
  "retrospective/season-1/report/sparse-merkle.live.js",
  "retrospective/season-1/report/striped-commitment.live.js",
  "retrospective/season-1/report/anatomy/iso.css",
  "retrospective/season-1/report/anatomy/LICENSE.txt",
  // Reserved for path-scoped demo headers in internal #647; empty for the archive shell.
  "_headers",
  // For search engines and AI readers: the program page's own pages, where its sitemap is, and
  // what each environment is (llmstxt.org). Each challenge site has its own three.
  "robots.txt",
  "sitemap.xml",
  "updates.xml",
  "llms.txt",
  "llms-full.txt",

  "bulletin.js",
  "auth-nav.js",
  "thread-anchor.js",
  "marks.js",
  "layout.js",
  "world-scene.js",
  "world-validator.js",
  // Lazy-loaded by a live challenge's workshop (internal #461); also the map compiler's layout.
  "world-compiler.js",
  "presentation.js",
  "projection.js",
  "refresh.js",

  // The page's own script and stylesheet.
  "v2.css",
  // The provably.fast sites' shared parts, from postquantum's home (kit.css).
  "kit.css",
  "kit.js",
  "hub.css",
  "hub-head.js",
  "front.js",
  "hub.js",
  "guide.js",
  "points.js",
  // The night sky over the front page's first screen, drawn from the medals.
  "sky.js",
  "standings.js",
  "standings.css",
  "ethereum.css",
  "ethereum.js",
  // The research graph's layout solver, run in a worker by v2.js.
  "cn-layout.js",
  "v2.js",

  "assets/favicon.svg",
  "assets/favicon-light.svg",
  "assets/world-runtime.js",
  "assets/motion-runtime.js",
  // stwo's share card, rendered by `npm run og` from og-card.html and checked
  // against it before deploy. The card source and the provenance sidecar are not public.
  "assets/og.png",
  // The program page's own share card, from research/discovery/og/hub-card.html.
  "assets/og-hub-sky-5.png",
  "assets/mascot-peek.svg",
  // The front page's chihuahua at its keyboard (sky.js).
  "assets/mascot-desk.webp",
  "assets/mascot-cheer.webp",
  "assets/bunker-dog.webp",
  // The standings page's DJ.
  "assets/mascot-dj.webp",
  // The front page's pixel sky: its gradient, hills, ground and moon, and its clouds (sky.js).
  "assets/sky-base.png",
  "assets/sky-clouds.png",
  "assets/mascot-lounge.svg",
  "assets/mascot-nap.svg",
  // The postquantum card's pet on the front page.
  "assets/falcon-ride.webp",
  // The starks card's pet on the front page, the professor at his board from starks.provably.fast.
  "assets/mascot-professor.webp",
  // The organizations kit.css draws in its logo band.
  "assets/logo-starknet-foundation.png",
  "assets/logo-starkware.png",

  "data/agent-onboarding.md",
  "data/internal-pilot.md",
  "data/whole-proof-agent.md",
  // The mathematics challenge's agent brief; build_participant_bundle.py keeps its pins.
  "data/mathematics-agent.md",
  // The Falcon challenge's agent brief (postquantum.provably.fast/agent-brief.md); pins kept the same way.
  "data/falcon-agent.md",
  "data/quantum-agent.md",
  // The whole-proof results the share image was drawn from (assets/og.provenance.json).
  "data/whole-proof-snapshot.json",
  "data/workshop-snapshot.json",
  "data/progress-notes.json",
  // The local-measurement harness for Challenge 2, byte-for-byte the evaluator's
  // (verify-projections.mjs compares each with research/discovery/proof_workload/).
  "data/whole-proof/privacy_prepare_input.rs",
  "data/whole-proof/privacy_prove_stdout.rs",
  "data/whole-proof/privacy_verify.rs",
  "data/whole-proof/pvfast_workload.rs",
  "data/whole-proof/recursion_meter.rs",
  "data/whole-proof/recursion_gates.diff",
  "data/campaigns.json",
  // What a quantum-safe account pays per transaction (research/mldsa/account/measure.py); both
  // provably.fast and postquantum.provably.fast read it.
  "data/pq-accounts.json",
  // Every frontier promoted so far, generated from the fork by
  // scripts/generate_frontier_history.py and checked by check_site.py.
  "data/frontier-history.json",
  "data/frontier-history-provable.json",
  "data/frontier-history-provable-100.json",
  "data/frontier-history-mainnet.json",
  "data/contributors.json",
  "data/index.json",
  "data/intake.json",
  "data/layout.json",
  "data/world.json",

  // The public participant client distribution (internal audit #61 item 1): the
  // reviewed standalone CLI bundle plus its digest manifest. The onboarding
  // document pins the bundle digest, so a version bump is a reviewed change
  // that updates this entry, the manifest, and the onboarding together.
  "data/participant/manifest.json",
  "data/participant/pvfast-participant-1.55.0.zip",

  // The bundles in assets/ redistribute these packages, transitively. Their licenses
  // require the copyright notice to accompany every copy. This set is cross-checked
  // against what the build actually bundled, recorded in the runtime manifest, so it
  // cannot silently fall behind a new transitive dependency.
  "vendor/THIRD_PARTY_NOTICES.md",
  "vendor/THREE-LICENSE",
  "vendor/ANIMEJS-LICENSE",
  "vendor/NUMBER-FLOW-LICENSE",
  "vendor/ESM-ENV-LICENSE",
];

// Declared literally, NOT derived from PUBLIC_FILES. Deriving it meant any
// vendor/ path added to the allowlist automatically counted as a license file and
// skipped the vendor prohibition, so the supposedly independent second gate would
// have waved through exactly the mistake it exists to catch, vendor/elk.bundled.cjs
// included. This is the only vendor/ content that may ever ship.
export const LICENSE_FILES = new Set([
  "vendor/THIRD_PARTY_NOTICES.md",
  "vendor/THREE-LICENSE",
  "vendor/ANIMEJS-LICENSE",
  "vendor/NUMBER-FLOW-LICENSE",
  "vendor/ESM-ENV-LICENSE",
]);

// vendor/<PACKAGE>-LICENSE, so the boundary test can turn a bundled package name
// from the runtime manifest into the file that must accompany it.
export const licensePathFor = (pkg) => `vendor/${pkg.replace(/^@/, "").replace(/\//g, "-").toUpperCase()}-LICENSE`;

// Anything matching these must never reach dist/, whatever the allowlist says.
// Checked as a second, independent gate so a mistaken allowlist entry still
// fails rather than shipping.
export const FORBIDDEN_PATTERNS = [
  { pattern: /(^|\/)node_modules(\/|$)/, reason: "dependency tree is build-time only" },
  { pattern: /(^|\/)scripts(\/|$)/, reason: "build and test scripts are source-only" },
  { pattern: /(^|\/)src(\/|$)/, reason: "bundle source is not served; the bundles in assets/ are" },
  { pattern: /(^|\/)vendor(\/|$)/, reason: "vendored build-time dependencies are not served" },
  { pattern: /(^|\/)tests?(\/|$)/, reason: "tests are not public" },
  { pattern: /(^|\/)\.codex(\/|$)/, reason: "repository internals" },
  { pattern: /(^|\/)\.git(\/|$)/, reason: "repository internals" },
  { pattern: /(^|\/)artifacts(\/|$)/, reason: "private evidence" },
  { pattern: /(^|\/)campaigns(\/|$)/, reason: "private evidence" },
  { pattern: /(^|\/)\.npmrc$/, reason: "install configuration is not public" },
  { pattern: /(^|\/)package(-lock)?\.json$/, reason: "manifest and lockfile are build-time only" },
  { pattern: /(^|\/)AGENTS\.md$/, reason: "repository internals" },
  { pattern: /(^|\/)START_HERE\.md$/, reason: "repository internals" },
  { pattern: /(^|\/)README\.md$/, reason: "repository internals" },
  { pattern: /\.manifest\.json$/, reason: "build provenance is not part of the public surface" },
  { pattern: /(^|\/)test-[^/]*\.(mjs|cjs|js)$/, reason: "tests are not public" },
  { pattern: /\.(py|sh|mjs|cjs)$/, reason: "only reviewed browser assets are served" },
  { pattern: /(^|\/)\.DS_Store$/, reason: "local noise" },
];

export function forbid(path) {
  if (LICENSE_FILES.has(path)) return null;
  for (const { pattern, reason } of FORBIDDEN_PATTERNS) if (pattern.test(path)) return reason;
  return null;
}

// Structural checks on the allowlist itself, run before anything is built so a
// malformed configuration cannot start a build.
export function validateManifest() {
  const problems = [];
  if (new Set(PUBLIC_FILES).size !== PUBLIC_FILES.length) problems.push("the allowlist contains duplicates");
  for (const path of PUBLIC_FILES) {
    if (typeof path !== "string" || path.length === 0) problems.push(`invalid allowlist entry: ${JSON.stringify(path)}`);
    else if (path.startsWith("/") || path.split("/").includes("..") || /^[a-zA-Z]+:/.test(path)) problems.push(`allowlisted path escapes the site root: ${path}`);
    else {
      const reason = forbid(path);
      if (reason) problems.push(`allowlisted path ${path} is also forbidden: ${reason}`);
    }
  }
  if (problems.length) throw new Error(`deployment manifest is invalid:\n  ${problems.join("\n  ")}`);
  return PUBLIC_FILES.length;
}
