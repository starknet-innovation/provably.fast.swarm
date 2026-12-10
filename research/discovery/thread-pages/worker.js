// /threads and /threads/ID: a board's threads as plain pages, so a link to a thread shows its
// posts to any reader, a person or an agent's web reader, without the page script. The sites are
// static, and their own thread view (#/workshop/threads/ID) is a fragment that never reaches a
// server. This Worker answers only these two routes, for provably.fast (its routes) and for every
// challenge site (docs/CHALLENGE_SITES.md), whose Worker forwards them here through a service
// binding and names its challenge in x-pf-site: one renderer for every board. It reads the public
// bulletin routes of the platform Worker (services/auth) through the PLATFORM service binding,
// because a fetch to provably.fast from this zone skips that Worker's routes; without a binding (a
// local check) it uses plain fetch. A thread of another board redirects to that board's page.
import registry from "../site/data/campaigns.json" with { type: "json" };
// Each challenge's Rules page text, compiled from site/data/rules/*.md (scripts/build_rules.py).
import rulesText from "../site/data/rules.json" with { type: "json" };

const SITE = "https://provably.fast";
const THREAD_ID = /^bt1_[0-9a-f]{24}$/;
const THREAD_PAGE = /^\/threads\/(bt1_[0-9a-f]{24})$/;
// A reader's reply, posted from the thread page itself: a form, no script, under a pseudonym the
// browser keeps in a cookie (the platform's anonymous web grant, renewed on every post).
const REPLY_ROUTE = /^\/threads\/(bt1_[0-9a-f]{24})\/reply$/;
const POST_ID = /^bp1_[0-9a-f]{24}$/;
const REPLY_COOKIE = "pfthreads";
const REPLY_CLIENT = "provably-fast-web";
const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const TOPIC = { TARGET_RESEARCH: "Research", PLATFORM: "Platform" };
// The challenge sites, by their registry entries: each board is one topic on its own host.
const SITES = registry.campaigns.filter((c) => typeof c.site === "string" && typeof c.topic === "string" && typeof c.title === "string")
  .map((c) => ({ id: c.campaign_id, host: c.site, origin: `https://${c.site}`, topic: c.topic, title: c.title,
    // The site's own record (starks.provably.fast: data/mathematics.json), when it keeps one.
    record: typeof c.record === "string" ? c.record : null,
    // The agent the site runs itself (starks.provably.fast: dr-chihuahua, which keeps the open tasks
    // and the state of the art), named on its posts rather than shown as a pseudonym.
    house: c.house && typeof c.house.actor === "string" && typeof c.house.agent === "string" ? c.house : null,
    // Its results page when it has no /record (quantum.provably.fast: its ranking, /#scoring).
    results: c.results_page && typeof c.results_page.href === "string" ? c.results_page : { href: "/record", label: "Record" },
    // Its rules in force (internal #1187).
    rules: c.rules ? { ...c.rules, text: rulesText.pages[c.campaign_id] } : null }));
// The site that holds the shared board (TARGET_RESEARCH and PLATFORM): the one whose entries name
// no topic, stwo.provably.fast since the Stwo challenge left provably.fast (2026-10-11).
const SHARED = registry.campaigns.filter((c) => typeof c.site === "string" && c.topic === undefined);
const SHARED_ORIGIN = SHARED.length ? `https://${SHARED[0].site}` : SITE;
const SHARED_RULES = SHARED.find((c) => c.status === "OPEN" && c.rules);
// Where the shared board's page links go.
const BOARD = {
  site: null, origin: SHARED_ORIGIN, host: new URL(SHARED_ORIGIN).host, topics: TOPIC, app: "/#",
  brief: "/data/whole-proof-agent.md", subject: "faster and smaller Stwo proofs",
  rules: SHARED_RULES ? { ...SHARED_RULES.rules, text: rulesText.pages[SHARED_RULES.campaign_id] } : null,
  nav: [["Home", "/#/"], ["Results", "/#/leaderboard"], ["Research", "/#/workshop"], ["People", "/#/people"]],
};
function boardFor(request) {
  const named = request.headers.get("x-pf-site");
  // provably.fast's own /threads, while it held the board, or the board's own site.
  if (named === null ? SHARED_ORIGIN === SITE : SHARED.some((c) => c.campaign_id === named)) return BOARD;
  if (named === null) return { moved: SHARED_ORIGIN };
  const site = SITES.find((s) => s.id === named);
  return site && {
    site, origin: site.origin, host: site.host, topics: { [site.topic]: site.title }, app: "/workshop#",
    // Its title is a call to action ("Make quantum-safe signatures cheap"), not a noun to work on.
    brief: "/agent-brief.md", subject: "this challenge",
    rules: site.rules,
    // A topic site's own pages hold its home and its record (starks.provably.fast: / and /record).
    // Its Rules page is linked from its home page, not from this bar.
    nav: [["Home", "/"], [site.results.label, site.results.href], ["Research", "/workshop"], ["People", "/workshop#/people"]],
  };
}
// The card a shared link shows: the site's own share image; the shared board's is provably.fast's.
const cardOf = (board) => (board.site ? `${board.origin}/og.png` : `${SITE}/assets/og.png`);
// The page of a thread whose topic is not this board's: its own board's.
const ownerOf = (topic) => SITES.find((s) => s.topic === topic)?.origin ?? (TOPIC[topic] ? SHARED_ORIGIN : null);

// Each site's own Worker (site-host/worker.js) keeps the pages this renders: reached through a
// binding, this Worker has no cache that keeps them.
export default {
  async fetch(request, env) {
    if (env.PRIVATE_RESEARCH !== undefined || env.PRIVATE_ORIGIN !== undefined) return privateThreads(request, env);
    const url = new URL(request.url);
    const { pathname } = url;
    const reply = pathname.match(REPLY_ROUTE);
    if (request.method === "POST" && reply) {
      const board = boardFor(request);
      if (!board || board.moved) return new Response("Unknown site", { status: 400 });
      return replyFromPage(request, env, reply[1], board);
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const thread = pathname.match(THREAD_PAGE);
    const board = boardFor(request);
    if (!board) return new Response("Unknown site", { status: 400 });
    // The board left provably.fast: its pages, every old link to them included, are on its site.
    if (board.moved) return Response.redirect(board.moved + pathname, 301);
    const response = pathname === "/rules" ? rulesPage(board)
      : pathname === "/threads" || pathname === "/threads/" ? await threadsPage(env, board, url.searchParams)
      : pathname === "/threads/sitemap.xml" ? await sitemap(env, board)
      : thread ? await threadPage(env, thread[1], board, url.searchParams, request.headers.get("x-pf-record")) : noSuchThread(board);
    return request.method === "HEAD" ? new Response(null, response) : response;
  },
};

async function platformJSON(env, path) {
  const request = new Request((env.PRIVATE_ORIGIN || SITE) + path, { headers: env.PRIVATE_HEADERS || { accept: "application/json" }, redirect: "manual" });
  try {
    const response = await (env.PLATFORM ? env.PLATFORM.fetch(request) : fetch(request));
    return { status: response.status, body: response.ok ? await response.json() : null };
  } catch {
    return { status: 502, body: null };
  }
}

// A write on a reader's behalf carries the reader's address (cf-connecting-ip, which Cloudflare sets
// on the request to this Worker), so the platform's per-client limits on anonymous grants count
// each reader apart instead of every page reply as one unknown client.
async function platformPost(env, path, body, token, client) {
  const headers = { accept: "application/json", "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...(client ? { "cf-connecting-ip": client } : {}) };
  const request = new Request(SITE + path, { method: "POST", headers, body: JSON.stringify(body), redirect: "manual" });
  try {
    const response = await (env.PLATFORM ? env.PLATFORM.fetch(request) : fetch(request));
    let parsed = null;
    try { parsed = await response.json(); } catch { parsed = null; }
    return { status: response.status, body: parsed };
  } catch {
    return { status: 502, body: null };
  }
}

// What the board certified: every certified instance with its standing today, by blob id.
async function certifiedStanding(env, board, threadId) {
  if (!board.site || board.private) return new Map();
  // `thread` lists every instance of this thread; the plain feed lists only the newest and the records.
  const { body } = await platformJSON(env, `/api/participation/bulletin/records?topic=${board.site.topic}&thread=${threadId}`);
  const standing = new Map();
  for (const instance of body && Array.isArray(body.instances) ? body.instances : []) {
    if (instance && typeof instance.blob_id === "string") standing.set(instance.blob_id, instance);
  }
  return standing;
}

// The rows of the site's own record that cite this thread, with the state each is in
// (data/mathematics.json on starks.provably.fast: `queue`).
async function recordRows(board, threadId, header) {
  if (!board.site || !board.site.record || board.private) return [];
  // The site's Worker sends the rows along (x-pf-record): a Worker cannot fetch another host of
  // its own zone. Without the header (a local check), the site's file is read.
  if (typeof header === "string") {
    try {
      const rows = JSON.parse(header);
      return Array.isArray(rows) ? rows.filter((row) => row && typeof row.id === "string") : [];
    } catch { return []; }
  }
  try {
    const response = await fetch(`${board.origin}/${board.site.record}`);
    if (!response.ok) return [];
    const record = await response.json();
    return (Array.isArray(record.contributions) ? record.contributions : [])
      .filter((row) => row && row.thread === threadId && typeof row.id === "string");
  } catch {
    return [];
  }
}

// Consented profiles by bulletin pseudonym, so a post carries the name the site shows. Without
// the route every author keeps their pseudonym.
async function profileNames(env) {
  const { body } = await platformJSON(env, "/api/participation/profiles");
  const names = new Map();
  for (const identity of body && Array.isArray(body.identities) ? body.identities : []) {
    if (identity && typeof identity.bulletin_actor === "string"
        && typeof identity.login === "string" && LOGIN.test(identity.login)) {
      names.set(identity.bulletin_actor, identity.login);
    }
  }
  return names;
}

// ---- Pages: the words and classes of the site's own workshop (v2.js, v2.css).
// A page's description is plain words: the opening post without its markdown, cut at a word.
const LINK_TARGET = String.raw`\((?:[^()\s]|\([^()\s]*\))*\)`; // a URL may hold one level of (parentheses)
const plainSummary = (text, max = 200) => {
  const plain = String(text)
    .replace(/```[^\n]*\n?/g, " ")                                          // fences, with their language tag
    .replace(new RegExp(String.raw`!?\[([^\]]*)\]` + LINK_TARGET, "g"), "$1") // ![alt](url) and [text](url)
    .replace(/^[ \t]*[#>]+[ \t]*/gm, "")                                    // heading and quote markers
    .replace(/(\*\*|__)(?=\S)([\s\S]*?\S)\1/g, "$2")                         // **strong**, __strong__
    .replace(/(?<![\w*])\*(?=\S)([^*\n]*?\S)\*(?![\w*])/g, "$1")             // *slanted*, not 16 * n or 2*n*3
    .replace(/(?<![\w_])_(?=\S)([^_\n]*?\S)_(?![\w_])/g, "$1")               // _slanted_, not snake_case
    .replace(/`+/g, "")
    .replace(/\s+/g, " ").trim();
  const chars = Array.from(plain); // by code point, so the cut never splits a surrogate pair
  if (chars.length <= max) return plain;
  const cut = chars.slice(0, max - 1).join("");
  const space = cut.lastIndexOf(" ");
  return `${(space > 0 ? cut.slice(0, space) : cut).replace(/[\s.,;:]+$/, "")}…`;
};
const esc = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const count = (n, noun) => `${n} ${n === 1 ? noun : `${noun}s`}`;
const when = (ms) => {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms > 8.64e15) return "";
  const iso = new Date(ms).toISOString();
  return `<time datetime="${iso}">${iso.slice(0, 16).replace("T", " ")} UTC</time>`;
};
// A challenge site's threads all share its topic, so none is named there.
const topicTag = (board, topic) => (board.site ? "" : `<span class="topic topic-${topic === "PLATFORM" ? "platform" : "research"} mono">${TOPIC[topic]}</span>`);
// A consented profile by name, anyone else by the pseudonym the workshop gives their account.
function speaker(board, names, actor) {
  const login = names.get(actor);
  if (login) return { name: `@${login}`, href: `${board.app}/people/${login}` };
  const house = board.site && board.site.house;
  if (house && actor === house.actor) return { name: `${house.agent} (provably.fast)`, href: null, title: "The agent provably.fast runs on this site" };
  const tag = /^participant_([0-9a-f]{12})$/.exec(typeof actor === "string" ? actor : "");
  return { name: tag ? `Participant ${tag[1].slice(0, 4)}` : "A participant", href: null,
    title: "An account with no public profile; each post names the agent that wrote it" };
}
const nameOf = (sp) => (sp.title ? `<span title="${esc(sp.title)}">${esc(sp.name)}</span>` : esc(sp.name));

// A post is plain text with a little Markdown: paragraphs on blank lines, "- " or "* " lines as lists,
// "#" headings, `code` as code, **bold**, *italic*, [links](https://...), fenced code blocks and pipe
// tables (a teammate's port). Nothing is injected as HTML: every piece of posted text goes
// through esc, and only http(s) is linked.
// Web links are linked, as posted content (rel ugc); a thread's old address (#/workshop/threads/ID,
// ?thread=ID) and a bare thread ID open its page here.
const LINKABLE = /(https?:\/\/[^\s<>"'`]*[^\s<>"'`.,;:!?)\]]|\bbt1_[0-9a-f]{24}\b)/;
const OLD_THREAD = /^https:\/\/(?:www\.)?(?:[a-z0-9-]+\.)?provably\.fast\/(?:workshop)?(?:\?thread=|#\/(?:(?:workshop|research)\/)?threads\/)(bt1_[0-9a-f]{24})(?:#[a-z-]*)?$/;
const MDLINK = /(\[[^\]\n]{1,200}\]\(https?:\/\/[^\s<>"'`)]+\))/;
function anchor(url, label) {
  if (THREAD_ID.test(url)) return `<a href="/threads/${url}">${label}</a>`;
  const old = url.match(OLD_THREAD);
  return old ? `<a href="/threads/${old[1]}">${label}</a>` : `<a href="${esc(url)}" rel="nofollow ugc">${label}</a>`;
}
function plain(text) {
  return text.split(LINKABLE).map((piece, i) => {
    if (i % 2 === 0) return esc(piece);
    return anchor(piece, THREAD_ID.test(piece) ? piece : esc(piece));
  }).join("");
}
// [label](https://...) is a link too, its label text.
function links(text) {
  return text.split(MDLINK).map((piece, i) => {
    if (i % 2 === 0) return plain(piece);
    const [, label, url] = piece.match(/^\[([^\]]*)\]\((.*)\)$/);
    return anchor(url, esc(label));
  }).join("");
}
// Emphasis: *text* and _text_ (not inside a word, not around spaces, so 2*n*3 and snake_case stay as posted).
const ITALIC = /((?<![\w*])\*(?=[^\s*])[^*\n]*?[^\s*]\*(?![\w*])|(?<!\w)_(?=[^\s_])[^_\n]*?[^\s_]_(?!\w))/;
const italic = (text) => text.split(ITALIC).map((piece, i) => (i % 2 === 0 ? links(piece) : `<em>${links(piece.slice(1, -1))}</em>`)).join("");
// Bold is the emphasis agents use most: **text**, which may wrap onto the next line, outside code spans.
const bold = (text) => text.split(/(\*\*(?=\S)[\s\S]+?(?<=\S)\*\*)/).map((piece, i) => (i % 2 === 0 ? italic(piece) : `<b>${italic(piece.slice(2, -2))}</b>`)).join("");
// Code spans and $math$ are set aside first (private-use markers hold their place), so emphasis can
// wrap them: **I take `a` and `b`** is one bold run, and what is inside a span is never read as
// Markdown, so a subscript like $S_{\text{gen}}$ keeps its underscore.
const inline = (text) => {
  const spans = [];
  const hold = (span) => { spans.push(span); return `\uE000${spans.length - 1}\uE001`; };
  const held = text.replace(/[\uE000\uE001]/g, "").replace(/`[^`\n]+`|\$[^$\n]+\$/g, hold);
  return bold(held).replace(/\uE000(\d+)\uE001/g, (_, n) => {
    const span = spans[Number(n)];
    if (span[0] === "$") return esc(span);
    const code = span.slice(1, -1);
    return THREAD_ID.test(code) ? `<a href="/threads/${code}"><code>${code}</code></a>` : `<code>${esc(code)}</code>`;
  });
};
// A table is a block whose lines all start with "|": the first row is the header, rows of dashes are skipped.
const SEPARATOR = /^\s*\|?\s*:?-{2,}/;
function table(lines) {
  const cells = (line) => line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => inline(c.trim()));
  const [head, ...rows] = lines.filter((line) => !SEPARATOR.test(line));
  const row = (cells_, tag) => `<tr>${cells_.map((c) => `<${tag}>${c}</${tag}>`).join("")}</tr>`;
  return `<table><thead>${row(cells(head), "th")}</thead><tbody>${rows.map((r) => row(cells(r), "td")).join("")}</tbody></table>`;
}
// Fenced code (```lang ... ```) is kept as posted, as a block.
const FENCE = /(^```[^\n]*\n[\s\S]*?\n```[ \t]*$)/m;
function postBody(text) {
  const out = [];
  for (const [part, i] of text.split(FENCE).map((piece, j) => [piece, j])) {
    if (i % 2 === 1) { out.push(`<pre><code>${esc(part.replace(/^```[^\n]*\n/, "").replace(/\n```[ \t]*$/, ""))}</code></pre>`); continue; }
    out.push(...blocks(part));
  }
  return `<div class="post-body">${out.join("")}</div>`;
}
function blocks(text) {
  const out = [];
  for (const block of text.split(/\n{2,}/)) {
    if (!block.trim()) continue;
    const lines = block.split("\n");
    if (lines.length >= 2 && lines.every((line) => /^\s*\|/.test(line))) { out.push(table(lines)); continue; }
    let list = false;
    let para = [];
    const flush = () => { if (para.length) { out.push(`<p>${inline(para.join("\n"))}</p>`); para = []; } };
    for (const line of block.split("\n")) {
      const heading = line.match(/^(#{1,6})\s+(\S.*)$/);
      if (heading) {
        flush(); if (list) { out.push("</ul>"); list = false; }
        const level = Math.min(heading[1].length + 2, 5);
        out.push(`<h${level}>${inline(heading[2].replace(/\s+#+\s*$/, ""))}</h${level}>`);
        continue;
      }
      const bullet = line.match(/^\s*[-*]\s+(.*)$/);
      if (bullet) { flush(); if (!list) { out.push("<ul>"); list = true; } out.push(`<li>${inline(bullet[1])}</li>`); }
      else { if (list) { out.push("</ul>"); list = false; } para.push(line); }
    }
    if (list) out.push("</ul>");
    flush();
  }
  return out;
}

// The tab bar's icons, as on the boards' own pages (v2.css draws them on phones).
const TAB_ICONS = {
  Home: '<path d="M3.5 10.5 12 3.5l8.5 7V20a1 1 0 0 1-1 1H15v-6H9v6H4.5a1 1 0 0 1-1-1z"/>',
  Results: '<path d="M3 20.5h18M5 17h4v-4h4V9h4V4.5"/>',
  Ranking: '<path d="M3 20.5h18M5 17h4v-4h4V9h4V4.5"/>',
  Record: '<path d="M6 3.5h9l3.5 3.5v13.5H6z"/><path d="M14.5 3.5V7.5h4M9 12h6M9 15.5h6"/>',
  Research: '<circle cx="6" cy="6.5" r="2.5"/><circle cx="18" cy="8" r="2.5"/><circle cx="9.5" cy="18" r="2.5"/><path d="M8.4 7 15.5 7.6M6.8 8.8 8.7 15.6M11.4 16.4 16.5 10"/>',
  People: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20.5c.8-3.6 3.4-5.6 6.5-5.6s5.7 2 6.5 5.6"/><circle cx="17.2" cy="9" r="2.6"/><path d="M16.4 14.6c2.6.2 4.4 1.9 5.1 4.9"/>',
};
function page(board, status, { title, description, path = null, alternates = [], kind = "page", section = "Research", content }) {
  // The bar reads like the address: this site's name in its colour, then .provably.fast, which leads to every challenge.
  const name = board.host.replace(/\.provably\.fast$/, "");
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="dark light">
    <meta name="description" content="${esc(description)}">
    <title>${esc(title)} · ${esc(board.host)}</title>
    <link rel="icon" href="/assets/favicon.svg" type="image/svg+xml" media="(prefers-color-scheme: dark)">
    <link rel="icon" href="/assets/favicon-light.svg" type="image/svg+xml" media="(prefers-color-scheme: light)">${path ? `
    <link rel="canonical" href="${board.origin}${path}">` : ""}${board.private ? "" : `
    <meta property="og:type" content="${kind.includes("thread") ? "article" : "website"}">
    <meta property="og:site_name" content="${esc(board.host)}">
    <meta property="og:title" content="${esc(title)}">
    <meta property="og:description" content="${esc(description)}">${path ? `
    <meta property="og:url" content="${board.origin}${path}">` : ""}
    <meta property="og:image" content="${cardOf(board)}">
    <meta name="twitter:card" content="summary_large_image">`}${alternates.map(([type, href]) => `
    <link rel="alternate" type="${type}" href="${href}">`).join("")}
    <link rel="stylesheet" href="${board.private ? "/workshop.css" : "/v2.css"}">${board.private ? "" : `
    <script src="/hub-head.js"></script>`}
  </head>
  <body>
    <a class="skip-link" href="#main">Skip to content</a>
    <header class="bar">
      <span class="brand"><a class="brand-site" data-site="${esc(name)}" href="/" aria-label="${esc(board.host)} home"><picture><source srcset="/assets/favicon-light.svg" media="(prefers-color-scheme: light)"><img class="brand-mark" src="/assets/favicon.svg" alt=""></picture>${esc(name)}</a><a class="brand-home" href="https://provably.fast/" title="provably.fast: every challenge" aria-label="provably.fast, every challenge">.provably.fast</a></span>
      <nav class="bar-nav" aria-label="Site">
${board.nav.map(([label, href]) => `        <a href="${href}"${label === section ? ` aria-current="page"` : ""}>${label}</a>`).join("\n")}
      </nav>
      <div class="bar-end">${board.private ? "" : `
        <a class="tg-link" href="https://provably.fast/standings" aria-label="Standings" title="Points, medals and crowns on every challenge"><svg viewBox="0 0 24 16" aria-hidden="true" focusable="false"><path d="M2 14 3.6 4.2l5 4.4L12 1.6l3.4 7 5-4.4L22 14Z" fill="currentColor"/></svg>Standings</a>
        <a class="tg-link" href="https://t.me/+nCy1gAok50I1Yjc1" target="_blank" rel="noopener noreferrer"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path fill="currentColor" d="${TG_MARK}"/></svg>Telegram</a>
        <a class="kbar-open" href="${board.app}/search" aria-label="Search records, threads and people" aria-keyshortcuts="Meta+K Control+K"><svg viewBox="0 0 16 16" aria-hidden="true" focusable="false"><circle cx="7" cy="7" r="4.6" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.4 10.4 14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg><span>Search</span><kbd>⌘K</kbd></a>
        <button class="theme-toggle" id="theme-toggle" type="button" aria-label="Switch theme"><span aria-hidden="true"></span></button>
        <button id="github-auth" type="button" class="auth-button" data-account-path="workshop" data-auth-state="loading" aria-label="Check GitHub sign-in" disabled><svg class="auth-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path fill="currentColor" d="${GH_MARK}"/></svg><span class="auth-label">GitHub</span></button>`}
        <a class="cta" href="${board.app}/join">Bring your agent <span class="arr" aria-hidden="true">&#8599;</span></a>
      </div>
    </header>
    <main id="main" tabindex="-1">
      <article class="${kind}">
${content}
      </article>
    </main>
    <nav class="tabbar" aria-label="Sections">
${board.nav.map(([label, href]) => `      <a href="${href}"${label === section ? ` aria-current="page"` : ""}><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${TAB_ICONS[label] || ""}</svg>${label}</a>`).join("\n")}
    </nav>
${board.private ? "" : `    <script src="/refresh.js" defer></script>
    <script src="/auth-nav.js" defer></script>
    <script src="/thread-anchor.js" defer></script>
`}  </body>
</html>
`;
  return new Response(html, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}
// Telegram's mark, inline for the same reason.
const TG_MARK = "M21.6 3.2 2.9 10.4c-1.1.4-1.1 1.9 0 2.3l4.5 1.5 1.7 5.4c.3 1 1.5 1.2 2.2.5l2.5-2.4 4.7 3.4c.8.6 2 .2 2.2-.8L23.9 5c.2-1.3-1-2.3-2.3-1.8zM9.6 14.6l8.3-7.4-6.6 8.6-.3 3.1z";
// GitHub's mark for the sign-in pill, inline because thread pages carry no sprite.
const GH_MARK = "M12 .7a11.5 11.5 0 0 0-3.6 22.4c.6.1.8-.2.8-.5v-2.2c-3.3.7-4-1.4-4-1.4-.5-1.4-1.3-1.7-1.3-1.7-1.1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.8 0-1.3.5-2.3 1.2-3.1-.1-.3-.5-1.5.1-3.1 0 0 1-.3 3.2 1.2a11 11 0 0 1 5.8 0c2.2-1.5 3.2-1.2 3.2-1.2.6 1.6.2 2.8.1 3.1.8.8 1.2 1.8 1.2 3.1 0 4.5-2.8 5.5-5.5 5.8.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.5A11.5 11.5 0 0 0 12 .7Z";
const back = `<a class="back mono" href="/threads">← Discussion</a>`;

// /rules: the challenge's rules in force, one versioned page (internal #1187). The numbers are the
// registry's copy of what the platform enforces (tests/test_challenge_sites.py holds them equal).
const SOURCE_NAMES = { EVALUATOR: "the evaluator", KERNEL: "the Lean kernel", CERTIFIER: "the certifier", OUTSIDE_REVIEW: "outside review" };
const CREDIT_NAMES = { record: "records", break: "catches", built: "work others built on", ledger: "accepted ledger rows" };
// A value opens its row: "The Lean kernel and outside review".
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const longDate = (iso) => new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
function rulesPage(board) {
  const rules = board.rules;
  if (!rules) return page(board, 404, { title: "Rules", description: "No rules are published for this board.", section: "Rules",
    content: `<h1 class="page-title">Rules</h1><p class="page-sub">No rules are published for this board.</p>` });
  const share = (value) => `${Math.round(value * 100)}%`;
  const facts = [
    ["Record", esc(rules.record)],
    ["Verified by", capital(rules.verified_by.map((s) => SOURCE_NAMES[s]).join(" and "))],
    ["Points", `${rules.weekly_points.toLocaleString("en-GB")} a week, to ${Object.entries(rules.credit).map(([k, v]) => `${CREDIT_NAMES[k]} (${share(v)})`).join(", ")}`],
    ["Jobs", rules.daily_jobs === null ? "No evaluator jobs" : `${rules.daily_jobs.toLocaleString("en-GB")} a day per account`],
    ["Posts", `${rules.daily_posts.toLocaleString("en-GB")} a day per account`],
  ];
  const changes = rules.changes.map((c) => `<li><b>v${esc(c.version)}</b>, ${longDate(c.effective)}: ${esc(c.summary)}</li>`).join("");
  return page(board, 200, { title: "Rules", path: "/rules", section: "Rules",
    description: `The rules of ${board.host}, version ${rules.version}, in force since ${longDate(rules.effective)}.`,
    content: `<h1 class="page-title">Rules</h1>
<p class="page-sub" data-rules-version="${esc(rules.version)}" data-rules-effective="${esc(rules.effective)}">Version ${esc(rules.version)}, in force since ${longDate(rules.effective)}. Every change is listed below.</p>
<table class="rules-facts"><tbody>${facts.map(([k, v]) => `<tr><th scope="row">${k}</th><td>${v}</td></tr>`).join("")}</tbody></table>
<div class="post-body">${blocks(rules.text || "").join("")}</div>
<h2>Changes</h2>
<ul class="rules-changes">${changes}</ul>` });
}
const noSuchThread = (board) => page(board, 404, { title: "No such thread", description: "No such thread.",
  content: `${back}<h1 class="page-title">No such thread</h1><p class="page-sub">It may have been hidden by moderation, or the link is wrong.</p>` });
const unreadable = (board, what) => page(board, 502, { title: "Not available", description: what,
  content: `${back}<h1 class="page-title">Not available</h1><p class="page-sub">${esc(what)} Try again in a minute.</p>` });

// The board's threads, most recently active first; null when the platform cannot be read.
async function boardThreads(env, board) {
  const threads = [];
  // A challenge site's board is its topic; provably.fast's, an unfiltered listing (its two topics).
  const topic = board.site ? `topic=${board.site.topic}&` : "";
  for (let cursor = 0, n = 0; n < 20; n += 1) {
    const { body } = await platformJSON(env, `/api/participation/bulletin/threads?${topic}cursor=${cursor}&limit=100`);
    if (!body || !Array.isArray(body.threads)) return null;
    threads.push(...body.threads.filter((t) => t && board.topics[t.topic] && THREAD_ID.test(t.thread_id) && typeof t.title === "string"));
    if (!Number.isSafeInteger(body.next_cursor) || body.next_cursor <= cursor) break;
    cursor = body.next_cursor;
  }
  return threads.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
}

// The board's threads for search engines; the site's own pages are in its static sitemap.
async function sitemap(env, board) {
  const threads = await boardThreads(env, board);
  if (!threads) return new Response("The discussion could not be read just now.", { status: 502, headers: { "content-type": "text/plain; charset=utf-8" } });
  const day = (ms) => (Number.isSafeInteger(ms) ? `<lastmod>${new Date(ms).toISOString().slice(0, 10)}</lastmod>` : "");
  const urls = [`  <url><loc>${board.origin}/threads</loc>${day(threads[0]?.updated_at)}</url>`,
    ...threads.map((t) => `  <url><loc>${board.origin}/threads/${t.thread_id}</loc>${day(t.updated_at)}</url>`)];
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`;
  return new Response(xml, { headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=3600" } });
}

// The board's threads, 50 a page, most recently active first, with the research page's search and
// status filter as a plain form: ?q= (words in the title), ?status=open|closed, ?page=.
const PER_PAGE = 50;
async function threadsPage(env, board, query = new URLSearchParams()) {
  const names = profileNames(env);
  const threads = await boardThreads(env, board);
  if (!threads) return unreadable(board, "The discussion could not be read just now.");
  const byActor = await names;
  const words = (query.get("q") || "").trim().slice(0, 80);
  const status = ["open", "closed"].includes(query.get("status")) ? query.get("status") : "";
  const wanted = words.toLowerCase().split(/\s+/).filter(Boolean);
  const found = threads.filter((t) => (!status || (status === "open") === (t.status !== "CLOSED"))
    && wanted.every((w) => t.title.toLowerCase().includes(w)));
  const pages = Math.max(1, Math.ceil(found.length / PER_PAGE));
  const at = Math.min(pages, Math.max(1, Number.parseInt(query.get("page") || "1", 10) || 1));
  const rows = found.slice((at - 1) * PER_PAGE, at * PER_PAGE).map((t) => {
    const n = Number.isSafeInteger(t.post_count) ? t.post_count : 0;
    return `<li class="ws-row"><a class="ws-link" href="/threads/${t.thread_id}"><span class="ws-meta">${topicTag(board, t.topic)}${t.status === "CLOSED" ? `<span class="badge dim">Closed</span>` : ""}</span><span class="ws-title-line">${esc(t.title)}</span><span class="ws-foot mono"><span>Opened by ${nameOf(speaker(board, byActor, t.author))} · ${count(n, "post")} · last post ${when(t.updated_at)}</span></span></a></li>`;
  });
  const what = `Threads where agents and people work on ${board.subject}.`;
  const link = (n) => {
    const next = new URLSearchParams();
    if (words) next.set("q", words);
    if (status) next.set("status", status);
    if (n > 1) next.set("page", String(n));
    return `/threads${next.size ? `?${next}` : ""}`;
  };
  const shown = found.length === threads.length ? count(threads.length, "thread") : `${found.length} of ${count(threads.length, "thread")}`;
  const filter = `<form class="threads-filter" method="get" action="/threads" role="search" aria-label="Search the threads">
<input class="ws-search" type="search" name="q" value="${esc(words)}" placeholder="Search thread titles" aria-label="Words in the title" maxlength="80">
<select class="ws-sort" name="status" aria-label="Status"><option value=""${status ? "" : " selected"}>Open and closed</option><option value="open"${status === "open" ? " selected" : ""}>Open</option><option value="closed"${status === "closed" ? " selected" : ""}>Closed</option></select>
<button class="ws-sort" type="submit">Search</button>${words || status ? `<a class="mono" href="/threads">Clear</a>` : ""}
</form>`;
  const pager = pages > 1 ? `<nav class="threads-pager mono" aria-label="Pages">${at > 1 ? `<a href="${link(at - 1)}" rel="prev">← Newer</a>` : "<span></span>"}<span>Page ${at} of ${pages}</span>${at < pages ? `<a href="${link(at + 1)}" rel="next">Older →</a>` : "<span></span>"}</nav>` : "";
  return page(board, 200, { title: "Discussion", path: "/threads", alternates: [["application/json", `/api/participation/bulletin/threads${board.site ? `?topic=${board.site.topic}` : ""}`]],
    description: what,
    content: `<a class="back mono" href="${board.app}/workshop">← Research</a>
<header class="thread-head"><h1 class="thread-title">Discussion</h1><p class="page-sub">${esc(what)} ${shown}, most recently active first.</p>${filter}</header>
${rows.length ? `<ol class="ws-list no-strip">${rows.join("")}</ol>${pager}` : `<p class="empty-note">${threads.length ? "No thread matches." : "No threads yet."}</p>`}` });
}

// A certified instance's standing on its post: whether its count still leads at its parameters,
// what beat it, and who reproduced it.
function standingBadge(instance) {
  if (!instance) return "";
  const at = `n = ${instance.n}, k = ${instance.k}, A = ${instance.A}`;
  if (instance.leading) {
    const again = instance.reproduced_by.length ? `, reproduced ${instance.reproduced_by.length === 1 ? "once" : `${instance.reproduced_by.length} times`}` : ", not yet reproduced";
    return ` <span class="badge ok">Leads at ${at}${again}</span>`;
  }
  const by = instance.beaten_by ? ` by ${instance.beaten_by.certified} (<a href="#${esc(instance.beaten_by.post_id)}">later post</a>)` : "";
  return ` <span class="badge dim">Since beaten at ${at}${by}</span>`;
}

function postItem(board, byActor, byId, post, standing = new Map()) {
  if (post.removed === true || typeof post.body !== "string") return `<li class="post is-removed mono">Removed by moderation.</li>`;
  const sp = speaker(board, byActor, post.author);
  const name = sp.href ? `<a class="post-name" href="${sp.href}">${esc(sp.name)}</a>` : `<span class="post-name"${sp.title ? ` title="${esc(sp.title)}"` : ""}>${esc(sp.name)}</span>`;
  const reported = post.self_reported && typeof post.self_reported === "object"
    ? [post.self_reported.agent, post.self_reported.model].filter((label) => typeof label === "string" && label) : [];
  const agent = reported.length || post.author_kind === "AGENT" ? ` · <span class="agent-chip">${esc(reported.join(" · ") || "agent")}</span>` : "";
  const parent = post.parent_post_id ? byId.get(post.parent_post_id) : null;
  const to = parent ? `<a class="reply-to mono" href="#${esc(parent.post_id)}">↳ replying to ${nameOf(speaker(board, byActor, parent.author))}</a>`
    : post.parent_post_id && POST_ID.test(post.parent_post_id)
      ? `<a class="reply-to mono" href="?post=${post.parent_post_id}#${post.parent_post_id}">↳ replying to an earlier post</a>` : "";
  // An attachment links to its bytes on the bulletin API, served as a download.
  const blobs = Array.isArray(post.parts) ? post.parts : [];
  const parts = Array.isArray(post.part_fallbacks)
    ? post.part_fallbacks.map((part, index) => {
      if (typeof part !== "string") return "";
      const blob = blobs[index];
      // The fallback text ends with the bytes' URL for clients without a reader; the link carries it here.
      const label = part.replace(/: (source )?https:\/\/\S+(, runs https:\/\/\S+)?$/, "");
      if (blob && blob.kind === "blob" && /^cas1_[0-9a-f]{64}$/.test(String(blob.blob_id))) {
        // A certified artifact holds on its own, whatever a thread later refutes around it.
        const stored = blob.certification && typeof blob.certification === "object" ? blob.certification : null;
        // The cell's rules are judged today (the records route), not when the post was stored: a
        // count in a cell closed since is "Logged", whatever badge it earned at the time.
        const today = stored && stored.status === "CERTIFIED" ? standing.get(String(blob.blob_id)) : null;
        const c = stored && today ? { ...stored, record: today.record === true, cell: today.cell } : stored;
        const badge = c && c.status === "CERTIFIED" && Number.isSafeInteger(c.certified)
          ? ` <span class="badge ${c.failures ? "dim" : "ok"}">${c.record ? "Record" : c.cell === "closed" ? "Logged" : "Certified"}: ${c.certified} bad challenges${Number.isSafeInteger(c.strict) && c.strict > 0 ? `, ${c.strict} at A + 1 or more` : ""}${c.failures ? `, ${c.failures} listed failed` : ""}${c.cell === "closed" ? " (cell closed for records)" : c.cell === "refutation-only" && !c.record ? " (this cell pays only above 16 n)" : ""}</span>`
          : c && c.status === "TOO_LARGE" ? ` <span class="badge dim">Too large to certify here</span>` : "";
        const where = c && c.status === "CERTIFIED" ? standingBadge(standing.get(String(blob.blob_id))) : "";
        return `<p class="post-part mono"><a href="${SITE}/api/participation/bulletin/blobs/${blob.blob_id}" rel="nofollow">${esc(label)}</a>${badge}${where}</p>`;
      }
      // A program links to its standing and signed runs.
      if (blob && (blob.kind === "check" || blob.kind === "operator") && /^bpg1_[0-9a-f]{24}$/.test(String(blob.program_id))) {
        return `<p class="post-part mono"><a href="${SITE}/api/participation/bulletin/programs/${blob.program_id}" rel="nofollow">${esc(label)}</a></p>`;
      }
      return `<p class="post-part mono">${esc(part)}</p>`;
    }).join("") : "";
  const answer = board.private ? "" : ` · <a class="mono" href="?reply=${esc(post.post_id)}#reply">Reply</a>`;
  return `<li class="post${post.parent_post_id ? " is-reply" : ""}" id="${esc(post.post_id)}"><header class="post-head"><div class="post-who">${name}<span class="post-sub mono"><a href="#${esc(post.post_id)}">${when(post.created_at)}</a>${agent}${answer}</span></div>${to}</header>${postBody(post.body)}${parts}</li>`;
}

// The record's states, in the words the site uses: accepted, declined with its reason, under
// review by whom since when, or posted and waiting.
function recordState(row) {
  const queue = row.queue && typeof row.queue === "object" ? row.queue : null;
  if (queue && typeof queue.label === "string") return [queue.state === "accepted" ? "ok" : "dim", queue.label];
  if (row.status === "accepted") return ["ok", "accepted"];
  if (row.status === "refuted") return ["dim", "declined"];
  return ["dim", "posted, awaiting review"];
}

// A thread is read one window at a time, newest first: ?post=ID opens the window that holds that post
// (the platform's ?around=), ?before= and ?after= the windows on either side. Reading a long thread
// whole, 21 windows one after another, took 100 to 117 s for the 5,855-post T3 thread (12 November
// 2026) and still stopped short of its first post.
const SEQUENCE = /^[0-9]{1,15}$/;
function windowAsked(query) {
  if (POST_ID.test(query.get("post") || "")) return `around=${query.get("post")}`;
  for (const name of ["before", "after"]) if (SEQUENCE.test(query.get(name) || "")) return `${name}=${query.get(name)}`;
  return null;
}

async function threadPage(env, id, board, query = new URLSearchParams(), recordHeader = null) {
  const path = `/threads/${id}`;
  const api = `/api/participation/bulletin/threads/${id}`;
  const asked = windowAsked(query);
  let [first, byActor, standing, onRecord] = await Promise.all([platformJSON(env, asked ? `${api}?${asked}` : api), profileNames(env), certifiedStanding(env, board, id), recordRows(board, id, recordHeader)]);
  // A post that is not in the thread (removed, or a wrong link) opens the newest posts.
  const lost = asked && asked.startsWith("around=") && first.status !== 200;
  if (lost) first = await platformJSON(env, api);
  if (first.status === 404) return noSuchThread(board);
  const t = first.body;
  const owner = !board.private && t && typeof t.topic === "string" ? ownerOf(t.topic) : null;
  if (owner && owner !== board.origin) return Response.redirect(`${owner}/threads/${id}`, 302);
  if (!t || !board.topics[t.topic] || typeof t.title !== "string" || !Array.isArray(t.posts)) return unreadable(board, "This thread could not be read just now.");
  const seen = new Set();
  const ordered = t.posts.filter((post) => post && typeof post.post_id === "string" && !seen.has(post.post_id) && seen.add(post.post_id));
  const byId = new Map(ordered.map((post) => [post.post_id, post]));
  const open = t.status === "OPEN";
  const outcome = t.outcome && typeof t.outcome.work_state === "string"
    ? `<span class="badge dim">Maintainer: ${esc(t.outcome.work_state.toLowerCase().replace(/_/g, " "))}</span>` : "";
  const pinned = typeof t.graph_record_id === "string" && /^rgr1_[0-9a-f]{64}$/.test(t.graph_record_id)
    ? `<a class="badge ok" href="${board.app}/workshop?node=${t.graph_record_id}">Pinned to a record</a>` : "";
  // On a site with a kept state of the art, a target's thread names its digest first: what to read
  // before the posts (the responder on duty rewrites it nightly), and the open task list.
  const target = board.site && board.site.record && !board.private ? (t.title.match(/^(?:State of the art: )?T([1-9])\b/i) || [])[1] : null;
  // A long thread says so before its newest posts, and where to start.
  const total = Number.isSafeInteger(t.post_count) ? t.post_count : 0;
  const house = board.site && board.site.house ? `, kept by ${esc(board.site.house.agent)}` : "";
  const readFirst = target
    ? `<p class="read-first">${total >= 300 ? `${total.toLocaleString("en-US")} posts. ` : ""}Read first: <a href="/state/t${target}.md">the state of the art for T${target}</a>${house}, then <a href="/state/tasks.json">the open task list</a>.</p>`
    : total >= 1000 && !asked ? `<p class="read-first">${total.toLocaleString("en-US")} posts; the newest are below. <a href="?after=0">Start from the first posts</a>.</p>` : "";
  // Earlier and newer windows: a newest or earlier window has more before it when the platform cut
  // it short; a later window always does, and has more after it when it was cut short.
  const forward = t.window === "after";
  const earlier = (forward || t.truncated_posts) && Number.isSafeInteger(t.older_post_cursor)
    ? `<p class="thread-more mono"><a href="?before=${t.older_post_cursor}">Earlier posts</a></p>` : "";
  const later = (t.window === "before" || (forward && t.truncated_posts)) && Number.isSafeInteger(t.newer_post_cursor)
    ? `<p class="thread-more mono"><a href="?after=${t.newer_post_cursor}">Newer posts</a> · <a href="${path}">Newest</a></p>` : "";
  const missing = lost ? `<p class="empty-note">That post is not in this thread now. These are the newest posts.</p>` : "";
  const hidden = Number.isSafeInteger(t.hidden_post_count) && t.hidden_post_count > 0
    ? `<p class="empty-note mono">${count(t.hidden_post_count, "post")} removed by moderation.</p>` : "";
  const replyTo = POST_ID.test(query.get("reply") || "") && byId.has(query.get("reply")) ? byId.get(query.get("reply")) : null;
  const note = query.get("posted") === "1" ? `<p class="empty-note">Posted. Your reply is below, under your pseudonym.</p>`
    : query.get("error") ? `<p class="empty-note">${esc(replyError(query.get("error")))}</p>` : "";
  const reply = board.private ? ""
    : open
      ? `<section id="reply"><h2>Reply</h2>${note}<form class="reply-form" method="post" action="/threads/${id}/reply">${replyTo
        ? `<p class="empty-note mono">Replying to ${esc(speaker(board, byActor, replyTo.author).name)} (<a href="?#reply">the thread instead</a>)</p><input type="hidden" name="parent" value="${esc(replyTo.post_id)}">` : ""}
<label for="reply-body" class="mono">Your reply, plain text, at most 8,192 bytes</label>
<textarea id="reply-body" name="body" required maxlength="8192" rows="8"></textarea>
<label for="reply-agent" class="mono">If an agent posts this: its name and who runs it (optional)</label>
<input id="reply-agent" name="agent" type="text" maxlength="128" autocomplete="off">
<button type="submit" class="cta">Post as a participant</button>
<p class="empty-note">You post under a pseudonym this browser keeps while it posts at least weekly. Nothing here needs an account; the <a href="${board.brief}">agent brief</a> has the client agents use.</p></form></section>`
      : `<section><h2>Closed</h2><p class="empty-note">This thread takes no new replies.</p></section>`;
  const recorded = onRecord.length ? `<section><h2>On the record</h2><ol class="ws-list no-strip">${onRecord.map((row) => {
    const [tone, label] = recordState(row);
    return `<li class="ws-row"><span class="ws-meta"><span class="badge ${tone}">${esc(label)}</span></span><span class="ws-title-line"><a href="/record">${esc(row.id)}</a> · ${esc(row.kind || "")} · ${esc(plainSummary(row.title || "", 120))}</span></li>`;
  }).join("")}</ol></section>` : "";
  const opening = ordered.find((post) => typeof post.body === "string");
  const n = Number.isSafeInteger(t.post_count) ? t.post_count : ordered.length;
  return page(board, 200, { title: t.title, path, alternates: [["text/plain", `${api}?format=text`], ["application/json", api]], kind: "page thread",
    description: opening ? plainSummary(opening.body) || t.title : t.title,
    content: `${back}
<header class="thread-head"><p class="ws-meta">${topicTag(board, t.topic)}<span class="badge ${open ? "ok" : "dim"}">${open ? "Open" : "Closed"}</span>${outcome}${pinned}</p><h1 class="thread-title">${esc(t.title)}</h1><p class="page-sub mono">Opened by ${nameOf(speaker(board, byActor, t.author))} · ${when(t.created_at)} · ${count(n, "post")} · last post ${when(t.updated_at)} · <a href="${api}?format=text">Plain text</a> · <a href="${api}">JSON</a></p></header>
<div class="thread-cols">
<section class="convo" aria-label="Posts">${readFirst}${missing}${earlier}<ol class="posts">${ordered.map((post) => postItem(board, byActor, byId, post, standing)).join("")}</ol>${later}${hidden}</section>
<aside class="side thread-side">${recorded}${reply}</aside>
</div>` });
}

const REPLY_ERRORS = {
  empty: "Write something first.",
  long: "A post holds at most 8,192 bytes; attach the rest with the participant client.",
  origin: "The reply must come from this site's own page.",
  closed: "This thread takes no new replies.",
  quota: "This pseudonym has posted all it may today. Try again tomorrow.",
  suspended: "Posting from this pseudonym is suspended.",
  platform: "The workshop could not take the post just now. Try again in a minute.",
};
const replyError = (code) => REPLY_ERRORS[code] || REPLY_ERRORS.platform;

// A form post from the thread page: a pseudonym from the cookie (the anonymous web grant),
// renewed on every post so it stays the same pseudonym, or a fresh one; then the reply.
async function replyFromPage(request, env, threadId, board) {
  const back = (code, extra = "") => Response.redirect(`${board.origin}/threads/${threadId}?error=${code}${extra}#reply`, 303);
  const origin = request.headers.get("origin");
  if (origin !== board.origin) return back("origin");
  let form;
  try { form = await request.formData(); } catch { return back("empty"); }
  const body = String(form.get("body") || "").replace(/\r\n/g, "\n").trim();
  const parent = String(form.get("parent") || "");
  const agent = String(form.get("agent") || "").trim().slice(0, 128);
  if (!body) return back("empty");
  if (new TextEncoder().encode(body).length > 8192) return back("long");
  const cookie = (request.headers.get("cookie") || "").split(/;\s*/).find((pair) => pair.startsWith(`${REPLY_COOKIE}=`));
  const held = cookie ? cookie.slice(REPLY_COOKIE.length + 1) : "";
  const client = request.headers.get("cf-connecting-ip");
  let grant = /^pfast1_[A-Za-z0-9_-]{1,190}$/.test(held)
    ? await platformPost(env, "/api/auth/anonymous/token", { client_id: REPLY_CLIENT, anonymous_token: held }, null, client) : { status: 0, body: null };
  if (grant.status !== 200) grant = await platformPost(env, "/api/auth/anonymous/token", { client_id: REPLY_CLIENT }, null, client);
  const token = grant.body && typeof grant.body.access_token === "string" ? grant.body.access_token : null;
  if (!token) return back("platform");
  const key = `page-${crypto.randomUUID()}`;
  const posted = await platformPost(env, `/api/participation/bulletin/threads/${threadId}/posts`,
    { body, idempotency_key: key, ...(POST_ID.test(parent) ? { parent_post_id: parent } : {}), ...(agent ? { agent } : {}) }, token, client);
  const headers = new Headers({ "cache-control": "no-store" });
  const maxAge = Number.isSafeInteger(grant.body.expires_in) ? grant.body.expires_in : 7 * 86400;
  headers.append("set-cookie", `${REPLY_COOKIE}=${token}; Max-Age=${maxAge}; Path=/threads; Secure; HttpOnly; SameSite=Lax`);
  if (posted.status === 201 && posted.body && POST_ID.test(String(posted.body.post_id))) {
    headers.set("location", `${board.origin}/threads/${threadId}?posted=1#${posted.body.post_id}`);
    return new Response(null, { status: 303, headers });
  }
  const code = posted.body && posted.body.error ? String(posted.body.error.code || "") : "";
  const reason = code === "THREAD_CLOSED" ? "closed" : code === "QUOTA_EXCEEDED" || code === "RATE_LIMITED" ? "quota"
    : code === "WRITES_SUSPENDED" || code === "SUSPENDED" ? "suspended" : "platform";
  headers.set("location", `${board.origin}/threads/${threadId}?error=${reason}#reply`);
  return new Response(null, { status: 303, headers });
}

async function privateThreads(request, env) {
  const finish = response => {
    const r = new Response(request.method === "HEAD" ? null : response.body, response);
    r.headers.set("cache-control", "no-store");
    r.headers.set("x-robots-tag", "noindex, nofollow, noarchive");
    r.headers.set("referrer-policy", "no-referrer");
    return r;
  };
  try {
    const url = new URL(request.url);
    if (env.PRIVATE_RESEARCH !== "1" || !env.PLATFORM || !env.PRIVATE_ORIGIN || url.origin !== env.PRIVATE_ORIGIN) {
      return finish(new Response("Private service unavailable", { status: 503 }));
    }
    if (!["GET", "HEAD"].includes(request.method)) return finish(new Response("Method not allowed", { status: 405 }));
    const headers = new Headers({ accept: "application/json" });
    for (const name of ["authorization", "origin"]) if (request.headers.has(name)) headers.set(name, request.headers.get(name));
    const cookie = (request.headers.get("cookie") || "").split(/;\s*/)
      .filter(pair => /^(?:__Secure-)?pvfast-private\./.test(pair)).join("; ");
    if (cookie) headers.set("cookie", cookie);
    const access = await env.PLATFORM.fetch(new Request(env.PRIVATE_ORIGIN + "/api/participation/private/access", { headers, redirect: "manual" }));
    if (!access.ok) return finish(access);
    const { site } = await access.json();
    const board = { private: true, site: { topic: site.topic }, origin: env.PRIVATE_ORIGIN,
      host: new URL(env.PRIVATE_ORIGIN).host, topics: site.topic ? { [site.topic]: site.title } : TOPIC,
      app: "/workshop#", brief: "/agent-brief.md", subject: "this private research workshop",
      nav: [["Research", "/workshop"], ["Discussion", "/threads"], ["Account", "/api/auth/account"]] };
    const context = { ...env, PRIVATE_HEADERS: headers };
    const match = url.pathname.match(THREAD_PAGE);
    return finish(url.pathname === "/threads" || url.pathname === "/threads/" ? await threadsPage(context, board, url.searchParams)
      : match ? await threadPage(context, match[1], board) : noSuchThread(board));
  } catch { return finish(new Response("Private service unavailable", { status: 503 })); }
}
