// A challenge's own site (data/campaigns.json "site"), served by this one Worker for every
// challenge: its export copies this file next to the site's wrangler.jsonc, which names the
// challenge (vars.SITE_CAMPAIGN), its domain, the PLATFORM binding to provably.fast's API Worker
// (services/auth) and the THREADS binding to its thread pages (research/discovery/thread-pages).
// Everything else comes from the registry entry, so a new challenge site needs no code:
// docs/CHALLENGE_SITES.md.
//
// - The site's own files (docs/, its landing page) are served first, by Cloudflare.
// - /workshop is provably.fast's challenge page itself (app.html, served at /app): the same files,
//   read from provably.fast, told which challenge this is (<meta name="pf-site">), titled for it.
//   Without a landing page it is also the home page. A site whose entry names no topic holds
//   the shared board: there the page is all of it, results and submissions included (the Stwo
//   challenges on stwo.provably.fast).
// - /threads and /threads/ID are provably.fast's thread pages, rendered for this site's board
//   (any reader, no script), and /threads/sitemap.xml lists them for search engines; the site's
//   own pages are in its docs/sitemap.xml. /rules comes from the same renderer.
//   /agent-brief.md is the challenge's agent brief.
// - /api/participation/* public reads, anonymous posting, and sign-in (the provably.fast
//   session, whose cookie covers this subdomain) go to the platform through the binding: a
//   fetch to provably.fast from this zone would skip that Worker and reach the static site.
const PLATFORM = "https://provably.fast";
const THREAD_PAGE = /^\/threads\/(bt1_[0-9a-f]{24})$/;
// A reply posted from a thread page's own form (thread-pages/worker.js): the form, the page's
// pseudonym cookie and the Origin go up; the redirect and the renewed cookie come back.
const THREAD_REPLY = /^\/threads\/bt1_[0-9a-f]{24}\/reply$/;
const REPLY_COOKIE = /^pfthreads=/;
// The responder on duty keeps each target's state of the art in a thread of the board, titled
// "State of the art: T3, ..." and the open task list in one titled "Open tasks, ...": the site
// serves the newest digest at /state/t3.md and the newest task list at /state/tasks.json, so an
// agent reads where things stand in one request. Five minutes behind at most.
const STATE_DIGEST = /^\/state\/([a-z0-9-]{1,32})\.md$/;
const STATE_TASKS = "/state/tasks.json";
// The research page's own files, where this site has none of the same name.
const APP_FILE = /^\/([a-z0-9-]+\.(js|css)|assets\/[A-Za-z0-9._\/-]{1,120}|data\/[A-Za-z0-9._\/-]{1,120})$/;
// Public reads only: no credential is ever forwarded on a read.
const READ = /^\/api\/participation\/[A-Za-z0-9_\/-]{1,200}$/;
const ANONYMOUS_WRITE = /^\/api\/participation\/bulletin\/threads(\/[A-Za-z0-9_-]{1,64}\/posts)?$/;
const TOKEN = "/api/auth/anonymous/token";
// The provably.fast session's own routes a site needs: who is signed in, signing in and out,
// and posting as them. Each POST must come from this site's own pages.
const SESSION_READ = new Set(["/api/auth/status", "/api/auth/identity", "/api/auth/submissions", "/api/auth/proofs"]);
// The shared board's agent brief: the open measured challenge's, as the page copies it (v2.js).
const SHARED_BRIEF = "whole-proof-agent.md";
const SESSION_WRITE = /^\/api\/auth\/(sign-in\/social|sign-out|bulletin\/threads|bulletin\/volunteers\/release|bulletin\/threads\/[A-Za-z0-9_-]{1,64}\/(posts|volunteer|close))$/;
const SESSION_COOKIE = /^(__Secure-)?pvfast\./;

const platform = (env, request) => (env.PLATFORM ? env.PLATFORM.fetch(request) : fetch(request));
const esc = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// The challenge's registry entry, read from provably.fast and kept for five minutes.
let registry = { at: 0, entry: null };
async function challenge(env) {
  if (registry.entry && Date.now() - registry.at < 300_000) return registry.entry;
  try {
    const response = await fetch(`${PLATFORM}/data/campaigns.json`);
    const entry = response.ok ? (await response.json()).campaigns.find((c) => c.campaign_id === env.SITE_CAMPAIGN && c.site) : null;
    if (entry) registry = { at: Date.now(), entry };
  } catch { /* keep the last entry read */ }
  return registry.entry;
}

// The reads behind the people board and the task list are slow to build (a thread listing, a
// thread, a blob; the graph's pages): each is kept in the Worker's cache for a minute and served
// from there, refreshed in the background once it is older than that, dropped after ten.
const CACHED_READ = /^\/api\/participation\/(graph|bulletin\/records)$/;
async function cached(request, ctx, ttl, build) {
  const store = typeof caches === "undefined" ? null : caches.default;
  if (!store || request.method !== "GET") return build();
  const url = new URL(request.url);
  const key = new Request(url.origin + url.pathname + url.search, { method: "GET" });
  const put = async () => {
    const fresh = await build();
    if (fresh.ok) {
      const copy = new Response(fresh.clone().body, fresh);
      copy.headers.set("x-built-at", String(Date.now()));
      copy.headers.set("cache-control", `public, max-age=${ttl * 10}`);
      await store.put(key, copy).catch(() => {});
    }
    return fresh;
  };
  const hit = await store.match(key).catch(() => undefined);
  if (hit) {
    const age = (Date.now() - Number(hit.headers.get("x-built-at") || 0)) / 1000;
    if (age < ttl * 10) {
      if (age >= ttl && ctx) ctx.waitUntil(put().catch(() => {}));
      const out = new Response(hit.body, hit);
      out.headers.set("cache-control", `public, max-age=${ttl}`);
      return out;
    }
  }
  return put();
}

// The event log's pages (/api/participation/bulletin/events?since=C&limit=N), which every visit to
// a research page reads by the dozen: a full page (N events after C) never changes, so it is kept a
// day; the newest page, still filling, fifteen seconds. Without this a long board's page waited
// 3 s for forty reads of 0.4 s each (starks.provably.fast, 23 November 2026).
const EVENTS = "/api/participation/bulletin/events";
async function cachedEvents(request, ctx, build) {
  const store = typeof caches === "undefined" ? null : caches.default;
  const url = new URL(request.url);
  const limit = Number(url.searchParams.get("limit"));
  if (!store || request.method !== "GET" || url.searchParams.has("tail") || !Number.isSafeInteger(limit) || limit < 1) return build();
  const key = new Request(url.origin + url.pathname + url.search, { method: "GET" });
  const hit = await store.match(key).catch(() => undefined);
  if (hit && (hit.headers.get("x-page") === "full" || Date.now() - Number(hit.headers.get("x-built-at") || 0) < 15000)) return new Response(hit.body, hit);
  const fresh = await build();
  if (!fresh.ok) return fresh;
  const text = await fresh.text();
  let full = false;
  try { const body = JSON.parse(text); full = Array.isArray(body.events) && body.events.length >= limit; } catch { /* kept briefly */ }
  const headers = new Headers(fresh.headers);
  headers.set("x-built-at", String(Date.now()));
  headers.set("x-page", full ? "full" : "open");
  headers.set("cache-control", full ? "public, max-age=86400" : "public, max-age=15");
  const out = new Response(text, { status: fresh.status, headers });
  if (ctx) ctx.waitUntil(store.put(key, out.clone()).catch(() => {}));
  return out;
}

export default {
  async fetch(request, env, ctx) {
    // private-host:begin
    if (env.PRIVATE_RESEARCH !== undefined || env.PRIVATE_ORIGIN !== undefined) return privateHost(request, env, ctx);
    // private-host:end
    const url = new URL(request.url);
    const reading = request.method === "GET" || request.method === "HEAD";
    // A site's earlier name answers with its current one, path and query kept: proven.provably.fast
    // became starks.provably.fast on 2026-10-18. Its wrangler.jsonc runs this Worker first on every
    // path, since Cloudflare would otherwise serve the old name's static files itself.
    if (env.CANONICAL_HOST && url.host !== env.CANONICAL_HOST) {
      return Response.redirect(`https://${env.CANONICAL_HOST}${url.pathname}${url.search}`, reading ? 301 : 308);
    }
    if (reading && url.pathname === "/agent-brief.md") {
      const entry = await challenge(env);
      if (!entry) return new Response("The agent brief is unavailable just now.", { status: 502 });
      const brief = await fetch(`${PLATFORM}/data/${entry.brief || SHARED_BRIEF}`);
      return new Response(brief.body, { status: brief.status, headers: { "content-type": "text/markdown; charset=utf-8", "cache-control": "public, max-age=300" } });
    }
    const thread = reading ? url.pathname.match(THREAD_PAGE) : null;
    // /rules is the same renderer's page: the challenge's rules in force (internal #1187).
    if (thread || (reading && (url.pathname === "/threads" || url.pathname === "/threads/" || url.pathname === "/threads/sitemap.xml"
        || url.pathname === "/rules"))) {
      // A thread from another board answers 301 to that board's site. The browser follows it:
      // following it here would send it back through the same binding, which answers 301 again.
      // The query names what the page's reply form answers (?reply=ID) or what just happened.
      // The site's own record rows for the thread go along in a header: a Worker cannot read
      // another host of its zone, and the renderer shows each row's queue state.
      const render = async () => {
        const headers = { accept: "text/html", "x-pf-site": env.SITE_CAMPAIGN };
        if (thread) headers["x-pf-record"] = await recordRows(env, thread[1]);
        // The query goes along: a thread's ?reply=, the listing's search, status and page (?q=, ?status=,
        // ?page=). Dropping it served page 1 of every thread to every search (23 November 2026).
        const query = url.pathname.endsWith("sitemap.xml") ? "" : url.search;
        const [upstream, app] = await Promise.all([
          env.THREADS.fetch(new Request(PLATFORM + url.pathname + query, { method: request.method, redirect: "manual", headers })),
          fetch(`${PLATFORM}/app`).then((r) => (r.ok ? r.text() : "")).catch(() => "")]);
        const kept = pick(upstream.headers, ["content-type", "cache-control", "location"]);
        if (!(kept.get("content-type") || "").startsWith("text/html") || request.method === "HEAD") return new Response(upstream.body, { status: upstream.status, headers: kept });
        // The shared files a thread page links (v2.css, auth-nav.js...) take the version the research
        // page names: a browser keeps them four hours, so an unversioned link showed a thread page
        // with the stylesheet from before a change for that long.
        const html = (await upstream.text()).replace(/(href|src)="\/([\w-]+\.(?:css|js))"/g, (whole, attr, file) => {
          const named = app.match(new RegExp(`["/]${file.replace(/\./g, "\\.")}\\?v=(\\w+)"`));
          return named ? `${attr}="/${file}?v=${named[1]}"` : whole;
        });
        return new Response(html, { status: upstream.status, headers: kept });
      };
      // A page of a long thread is a few platform reads, seconds to build, so this Worker keeps it:
      // the renderer, reached through a binding, kept nothing in its own cache (a second read of a
      // page took as long as the first, 12 November 2026). A page answering a reply is built fresh.
      const answering = ["reply", "posted", "error"].some((name) => url.searchParams.has(name));
      return answering ? render() : cached(request, ctx, 60, render);
    }
    if (request.method === "POST" && THREAD_REPLY.test(url.pathname)) {
      // The thread pages mint the reader's grant and post for them, so they need the address too.
      const headers = { "x-pf-site": env.SITE_CAMPAIGN, "content-type": request.headers.get("content-type") || "application/x-www-form-urlencoded",
        ...visitor(request) };
      const origin = request.headers.get("origin");
      if (origin) headers.origin = origin;
      const cookie = (request.headers.get("cookie") || "").split(/;\s*/).find((pair) => REPLY_COOKIE.test(pair));
      if (cookie) headers.cookie = cookie;
      const body = await request.text();
      if (body.length > 65_536) return new Response("Too large", { status: 413 });
      const upstream = await env.THREADS.fetch(new Request(PLATFORM + url.pathname, { method: "POST", redirect: "manual", headers, body }));
      const response = new Response(upstream.body, { status: upstream.status, headers: pick(upstream.headers, ["content-type", "cache-control", "location"]) });
      for (const line of upstream.headers.getSetCookie()) if (REPLY_COOKIE.test(line)) response.headers.append("set-cookie", line);
      return response;
    }
    const digest = reading ? url.pathname.match(STATE_DIGEST) : null;
    if (digest || (reading && url.pathname === STATE_TASKS)) return cached(request, ctx, 120, () => state(env, digest ? digest[1] : null));
    // The page's links are relative, so /workshop/ would load none of its files: one address.
    if (reading && url.pathname === "/workshop/") return Response.redirect(`${url.origin}/workshop${url.search}`, 301);
    if (reading && url.pathname === "/workshop") return workshop(request, env);
    if (reading && url.pathname === "/") {
      const own = await env.ASSETS.fetch(request);
      return own.status === 404 ? workshop(request, env) : own;
    }
    if (reading && APP_FILE.test(url.pathname)) {
      const own = await env.ASSETS.fetch(request);
      // The query too: the page names each script by its digest (v=), so a new deployment is
      // never served a cached copy of the last one.
      if (own.status === 404) return verified(url, await fetch(PLATFORM + url.pathname + url.search, { method: request.method }));
      // The program's front page on provably.fast reads a site's own public data (mathematics.json).
      if (!url.pathname.startsWith("/data/")) return served(url, own);
      const readable = new Response(own.body, own);
      readable.headers.set("access-control-allow-origin", PLATFORM);
      return readable;
    }
    if (url.pathname.startsWith("/api/auth/")) return session(request, env, url);
    const read = request.method === "GET" && READ.test(url.pathname);
    const write = request.method === "POST" && ANONYMOUS_WRITE.test(url.pathname);
    if (!read && !write) {
      if (url.pathname.startsWith("/api/")) return new Response("Not found", { status: 404 });
      const asset = await env.ASSETS.fetch(request);
      return asset.status === 404 && reading && !url.pathname.startsWith("/data/") ? notFound(request, env, asset) : served(url, asset);
    }
    // Only what the platform needs: no cookies, and the bearer only on writes.
    const headers = { accept: "application/json" };
    if (write) {
      headers["content-type"] = "application/json";
      const bearer = request.headers.get("authorization");
      if (bearer) headers.authorization = bearer;
    }
    if (read && CACHED_READ.test(url.pathname) && !request.headers.has("authorization")) {
      return cached(request, ctx, 60, () => forward(request, env, url, headers, false));
    }
    if (read && url.pathname === EVENTS && !request.headers.has("authorization")) {
      return cachedEvents(request, ctx, () => forward(request, env, url, headers, false));
    }
    // A page that holds a board names it, and an unchanged board comes back as a 304 with no body
    // (services/auth edgeCached, tagged): quantum.provably.fast reads its 3 MB board every two minutes.
    const held = read ? request.headers.get("if-none-match") : null;
    if (held) headers["if-none-match"] = held;
    return forward(request, env, url, headers, write);
  },
};

// The rows of the site's record (registry "record", data/mathematics.json on starks) that cite a
// thread, as JSON for the renderer's header: id, kind, title, status and queue state, under 8 KB.
async function recordRows(env, threadId) {
  const entry = await challenge(env);
  if (!entry || typeof entry.record !== "string" || !env.ASSETS) return "[]";
  try {
    const own = await env.ASSETS.fetch(new Request(`https://${entry.site}/${entry.record}`));
    if (!own.ok) return "[]";
    const record = await own.json();
    const rows = (Array.isArray(record.contributions) ? record.contributions : [])
      .filter((row) => row && row.thread === threadId && typeof row.id === "string")
      // A title goes one character past the renderer's 120, so it knows to cut it at a word, with an ellipsis.
      .map((row) => ({ id: row.id, kind: row.kind, title: String(row.title || "").slice(0, 121), status: row.status, queue: row.queue || null }));
    const json = JSON.stringify(rows);
    return json.length > 8192 ? JSON.stringify(rows.slice(0, 8)) : json;
  } catch {
    return "[]";
  }
}

// The newest digest or task list the responder on duty posted on the board (see STATE_DIGEST).
async function state(env, name) {
  const entry = await challenge(env);
  if (!entry || !entry.topic) return new Response("No state is kept for this site.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  const wanted = name ? `state of the art: ${name.toLowerCase()}` : "open tasks";
  const threads = [];
  for (let cursor = 0, n = 0; n < 10; n += 1) {
    const page = await platform(env, new Request(`${PLATFORM}/api/participation/bulletin/threads?topic=${entry.topic}&cursor=${cursor}&limit=100`, { headers: { accept: "application/json" } }));
    if (!page.ok) return new Response("The board could not be read just now.", { status: 502, headers: { "content-type": "text/plain; charset=utf-8" } });
    const listing = await page.json();
    threads.push(...(Array.isArray(listing.threads) ? listing.threads : []));
    if (!Number.isSafeInteger(listing.next_cursor) || listing.next_cursor <= cursor) break;
    cursor = listing.next_cursor;
  }
  const kept = threads.filter((t) => t && typeof t.title === "string" && t.title.toLowerCase().startsWith(wanted))
    .sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0))[0];
  if (!kept) return new Response(`Nothing is kept yet for ${name ? name.toUpperCase() : "the task list"}.`, { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  const detail = await platform(env, new Request(`${PLATFORM}/api/participation/bulletin/threads/${kept.thread_id}`, { headers: { accept: "application/json" } }));
  if (!detail.ok) return new Response("The board could not be read just now.", { status: 502, headers: { "content-type": "text/plain; charset=utf-8" } });
  const t = await detail.json();
  // The keeper's own newest post that carries the kept file (the thread's author): a digest attaches
  // T3-records.jsonl, a task list tasks.json. Replies, by others or by the keeper answering a question
  // in the thread, never pass as the state.
  const file = (p) => (Array.isArray(p.parts) ? p.parts : []).find((part) => part && part.kind === "blob" && /^cas1_[0-9a-f]{64}$/.test(String(part.blob_id))
    && part.name === (name ? `${name.toUpperCase()}-records.jsonl` : "tasks.json"));
  const own = (Array.isArray(t.posts) ? t.posts : []).filter((p) => p && p.author === t.author && typeof p.body === "string" && file(p));
  const latest = own[own.length - 1];
  if (!latest) return new Response("Nothing is kept yet.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  const headers = { "cache-control": "public, max-age=300", "access-control-allow-origin": "*" };
  if (name) {
    const foot = `\n\nFrom https://${entry.site}/threads/${kept.thread_id} (post ${latest.post_id}). Reply there.\n`;
    return new Response(latest.body + foot, { headers: { ...headers, "content-type": "text/markdown; charset=utf-8" } });
  }
  const blob = await platform(env, new Request(`${PLATFORM}/api/participation/bulletin/blobs/${file(latest).blob_id}`));
  return new Response(blob.body, { status: blob.status, headers: { ...headers, "content-type": "application/json; charset=utf-8" } });
}

// A file named by its digest (?v=, the first twelve hex digits of its SHA-256, as every build stamps
// them) never changes at that address. Source files (the evaluator's Rust, the kit's Python) read as text in the browser,
// not as a download under some guessed type.
const DIGEST = /^[0-9a-f]{12}$/;
const SOURCE = /\.(rs|py|cairo|toml|lock)$/;
// The site's own files are deployed with the pages that name them, so their names hold.
function served(url, response, named = true) {
  const digest = named && DIGEST.test(url.searchParams.get("v") || "");
  const source = SOURCE.test(url.pathname);
  if (response.status !== 200 || (!digest && !source)) return response;
  const out = new Response(response.body, response);
  if (digest) out.headers.set("cache-control", "public, max-age=31536000, immutable");
  if (source) out.headers.set("content-type", "text/plain; charset=utf-8");
  return out;
}

// A path nothing serves gets the site's own docs/404.html, with status 404. Not by wrangler's
// not_found_handling: with it, a browser's navigation to a path with no file gets that page from
// Cloudflare before this Worker runs (assets_navigation_prefers_asset_serving), which would hide
// /workshop, /threads and, on a site without a landing page, its home. "/404" because
// html_handling answers /404.html with a redirect to it.
async function notFound(request, env, plain) {
  const page = await env.ASSETS.fetch(new Request(new URL("/404", request.url), { method: request.method })).catch(() => null);
  return page && page.ok ? new Response(page.body, { status: 404, headers: page.headers }) : plain;
}

// A file read from provably.fast may not be the one the digest names: a site deployed first names a
// file provably.fast does not serve yet. Kept for a year only if its bytes match the name; else as sent.
async function verified(url, response) {
  const v = url.searchParams.get("v") || "";
  if (!DIGEST.test(v) || response.status !== 200 || !response.body) return served(url, response, false);
  const body = await response.arrayBuffer();
  const hash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", body))].map((b) => b.toString(16).padStart(2, "0")).join("");
  return served(url, new Response(body, response), hash.slice(0, 12) === v);
}

function pick(source, names) {
  const headers = new Headers();
  for (const name of names) if (source.has(name)) headers.set(name, source.get(name));
  return headers;
}

async function forward(request, env, url, headers, write, keepCookies = false) {
  const body = write ? await request.text() : undefined;
  if (body !== undefined && body.length > 65_536) return new Response("Too large", { status: 413 });
  const upstream = await platform(env, new Request(PLATFORM + url.pathname + url.search, { method: request.method, headers, body }));
  const response = new Response(upstream.body, upstream);
  if (!keepCookies) response.headers.delete("set-cookie");
  response.headers.delete("access-control-allow-origin");
  if (write || keepCookies) response.headers.set("cache-control", "no-store");
  return response;
}

// The visitor's address, as Cloudflare set it on the request to this Worker (a client cannot set
// it), for the platform's per-client limits on anonymous grants and its client block. Only this
// header is passed on, never one the visitor chose (x-forwarded-for and the like).
function visitor(request) {
  const address = request.headers.get("cf-connecting-ip");
  return address ? { "cf-connecting-ip": address } : {};
}

// The provably.fast session, presented from this site: only its own cookie goes up, a POST only
// from this site's pages (the platform checks the Origin again), and the visitor's address so
// its rate limits count them alone, a new anonymous grant's included. Signing in names this site,
// so the platform returns here.
async function session(request, env, url) {
  if (request.method === "POST" && url.pathname === TOKEN) {
    return forward(request, env, url, { accept: "application/json", "content-type": "application/json", ...visitor(request) }, true);
  }
  if (request.method === "GET" && url.pathname === "/api/auth/account") {
    return Response.redirect(`${PLATFORM}/api/auth/account`, 302);
  }
  const read = request.method === "GET" && SESSION_READ.has(url.pathname);
  const write = request.method === "POST" && SESSION_WRITE.test(url.pathname);
  if (!read && !write) return new Response("Not found", { status: 404 });
  const origin = request.headers.get("origin");
  if (write && origin !== url.origin) return Response.json({ schema_version: 1, error: { code: "ORIGIN_REQUIRED" } }, { status: 403 });
  const headers = { accept: "application/json" };
  const cookie = (request.headers.get("cookie") || "").split(/;\s*/).filter((pair) => SESSION_COOKIE.test(pair)).join("; ");
  if (cookie) headers.cookie = cookie;
  Object.assign(headers, visitor(request));
  if (!write) return forward(request, env, url, headers, false, true);
  headers.origin = origin;
  headers["content-type"] = "application/json";
  if (url.pathname === "/api/auth/sign-in/social") {
    let body;
    try { body = JSON.parse(await request.text()); } catch { body = null; }
    if (!body || Object.keys(body).join(",") !== "provider") return Response.json({ schema_version: 1, error: { code: "SIGN_IN_OPTIONS_INVALID" } }, { status: 400 });
    const upstream = await platform(env, new Request(PLATFORM + url.pathname, { method: "POST", headers, body: JSON.stringify({ provider: body.provider, return_to: env.SITE_CAMPAIGN }) }));
    const response = new Response(upstream.body, upstream);
    response.headers.set("cache-control", "no-store");
    return response;
  }
  return forward(request, env, url, headers, true, true);
}

// provably.fast's challenge page, for this site's challenge: the same files, named and titled.
async function workshop(request, env) {
  const [upstream, entry, card, landing] = await Promise.all([fetch(`${PLATFORM}/app`), challenge(env),
    env.ASSETS.fetch(new Request(new URL("/og.png", request.url))).then((r) => r.ok).catch(() => false),
    env.ASSETS.fetch(new Request(new URL("/", request.url))).then((r) => (r.ok ? r.text() : "")).catch(() => "")]);
  if (!upstream.ok) return new Response("The research page is unavailable just now.", { status: 502 });
  const host = new URL(request.url).host;
  // One address per page for search engines: the shared board's page is its site's home.
  const canonical = `https://${host}${entry && !entry.topic ? "/" : "/workshop"}`;
  let html = (await upstream.text()).replace("<head>", `<head>\n    <meta name="pf-site" content="${esc(env.SITE_CAMPAIGN)}">\n    <link rel="canonical" href="${canonical}">`);
  // The bar and the footer name this site before any script runs: renamed in the browser
  // (v2.js, for a copy served elsewhere), the whole bar moved a moment after it painted.
  const name = host.replace(/\.provably\.fast$/, "");
  html = html.replace(/<a class="brand-site" data-site="[^"]*" href="[^"]*" aria-label="[^"]*">(<svg[^>]*>[\s\S]*?<\/svg>)[^<]*<\/a>/g,
    (_, mark) => `<a class="brand-site" data-site="${esc(name)}" href="/" aria-label="${esc(host)} home">${mark}${esc(name)}</a>`)
    .replace(/<a class="foot-mark" href="[^"]*" aria-label="[^"]*">(<svg[^>]*>[\s\S]*?<\/svg>)[^<]*<\/a>/g,
      (_, mark) => `<a class="foot-mark" href="/" aria-label="${esc(host)} home">${mark}${esc(host)}</a>`);
  if (entry) {
    const set = (attribute, name, value) => {
      html = html.replace(new RegExp(`(<meta ${attribute}="${name}" content=")[^"]*(")`), `$1${esc(value)}$2`);
    };
    set("property", "og:site_name", host);
    // The shared board's page keeps its own words, title and card, now at its own address.
    if (!entry.topic) {
      html = html.replace(/(<title>[^<]* · )[^<]*(<\/title>)/, `$1${esc(host)}$2`);
      set("property", "og:url", `https://${host}/`);
      return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
    }
    html = html.replace(/<title>[^<]*<\/title>/, `<title>${esc(entry.title)} · ${esc(host)}</title>`);
    // The shared board's hero is not this page: it opens without it, as the script would leave it.
    html = html.replace('<section class="route" id="route-home" data-route="home"', '<section class="route" id="route-home" data-route="home" hidden');
    set("name", "description", entry.note);
    set("property", "og:url", `https://${host}/workshop`);
    // The Season 1 report is the shared board's, so a topic site's bar leaves it out.
    html = html.replace(/\s*<a href="https:\/\/provably\.fast\/retrospective\/[^"]*">[^<]*<\/a>/g, "");
    // So are the shared board's words about Stwo and who runs it: a topic site speaks for its challenge
    // alone (starks.provably.fast invites researchers from anywhere).
    html = html.replace(/(<p class="kit-sub">)[^<]*(<\/p>)/, (_, open, close) => `${open}${esc(entry.note)}${close}`)
      .replace(/\s*<p class="kit-orgs-row"><span class="kit-org-label">Run by<\/span><a class="kit-org kit-org-sf"[^>]*><\/a><\/p>/, "")
      .replace(/(<p class="ws-lede">Every thread and result, in the order it arrived\.)[^<]*(<\/p>)/, "$1$2");
    for (const [attribute, prefix] of [["property", "og"], ["name", "twitter"]]) {
      set(attribute, `${prefix}:title`, entry.title);
      set(attribute, `${prefix}:description`, entry.note);
      if (card) set(attribute, `${prefix}:image`, `https://${host}/og.png`);
    }
    if (card) set("property", "og:image:alt", entry.title);
    // A site with pages of its own keeps its own bar here, so its other pages stay one click
    // away; Research and People become this page's routes.
    for (const nav of [/<nav class="bar-nav"[\s\S]*?<\/nav>/, /<nav class="tabbar"[\s\S]*?<\/nav>/]) {
      const mine = landing.match(nav);
      if (!mine) continue;
      const bar = mine[0].replace(/ aria-current="page"/g, "")
        .replace(/href="\/workshop#\/people"/g, 'href="#/people" data-route="people"')
        .replace(/href="\/workshop"/g, 'href="#/workshop" data-route="workshop"');
      html = html.replace(nav, () => bar);
    }
  }
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}

// private-host:begin
// Private instances use the same source, but only their bound services and pinned
// local assets. No public registry, asset fallback, anonymous token or shared cookie.
// Everything between private-host markers stays out of the public copies of this file
// (site-host/public_worker.py, used by every challenge site's export).
const PRIVATE_BOOTSTRAP = new Set([
  "GET /api/auth/status", "GET /api/auth/account", "GET /api/auth/account.js",
  "GET /api/auth/account-api.js", "GET /api/auth/account.css",
  "GET /api/auth/device", "GET /api/auth/device.js", "GET /api/auth/device-api.js",
  "GET /api/auth/callback/github", "POST /api/auth/sign-in/social", "POST /api/auth/sign-out",
  "POST /api/auth/device/code", "POST /api/auth/device/token",
]);
// Files an agent needs before it has a grant, such as the participant client and a join script.
// Each private instance names its own, top-level files only; a malformed list stops the instance.
const PRIVATE_PUBLIC_FILE = /^\/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function privatePublicFiles(value) {
  if (value === undefined) return new Set();
  try {
    const files = JSON.parse(value);
    if (Array.isArray(files) && files.length <= 8
        && files.every(file => typeof file === "string" && PRIVATE_PUBLIC_FILE.test(file) && !file.includes(".."))) {
      return new Set(files);
    }
  } catch {}
  return null;
}
function privateHeaders(request) {
  const headers = pick(request.headers, ["accept", "authorization", "content-type", "origin", "cf-connecting-ip"]);
  const cookie = (request.headers.get("cookie") || "").split(/;\s*/)
    .filter(pair => /^(?:__Secure-)?pvfast-private\./.test(pair)).join("; ");
  if (cookie) headers.set("cookie", cookie);
  return headers;
}
function privateReply(response, head = false, cacheControl = "no-store") {
  const result = new Response(head ? null : response.body, response);
  result.headers.set("cache-control", cacheControl);
  result.headers.set("x-robots-tag", "noindex, nofollow, noarchive");
  result.headers.set("referrer-policy", "no-referrer");
  result.headers.set("x-content-type-options", "nosniff");
  result.headers.set("x-frame-options", "DENY");
  result.headers.set("content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
  result.headers.delete("access-control-allow-origin");
  return result;
}
// The page an unsigned visitor sees. It names no project: only that access is by invitation, and,
// after the platform refused a GitHub account that is not a member, that this account is not one.
function signInPage(denied) {
  const [title, text] = denied
    ? ["This GitHub account is not a member", "Access is by invitation, and the account you signed in with is not on this workspace's member list. Send your GitHub username to the person who invited you, then sign in again."]
    : ["Sign in", "This workspace is open to invited members. Sign in with the GitHub account you were invited with."];
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign in</title><link rel="stylesheet" href="/private-login.css"><main><h1>${title}</h1><p>${text}</p><button type="button">Sign in with GitHub</button></main><script src="/private-login.js" defer></script></html>`;
}
// Speed. A page load asks for a dozen files and as many bulletin reads, and each used to wait on the
// platform's member check (several database round trips) and then on the read itself.
//
// So a member's check is reused for a minute per credential. What is reused is kept in this data
// center's edge cache, where every isolate reads it: when the last good check started, and when the
// last refusal's check started. A good check counts only if it started less than a minute ago and
// after the last refusal; otherwise the check is made again before anything is served. So a refusal
// any isolate here sees ends access at the next request, and a slower check that started before the
// refusal cannot bring access back.
//
// The bulletin reads below (threads, posts and blobs) are the same for every member (the platform
// serves them without a credential on public instances), so the ones a checked member asks for are
// kept at this data center: fresh for fifteen seconds, then served for up to an hour while they
// refresh (x-built-at says when each read started; a page that got an old one asks again with
// x-lab-fresh: 1, which always waits for the platform's answer). A write through this host, a
// maintainer's included, makes every read kept before it stale. A read the platform no longer finds,
// such as a hidden thread, post or blob, drops its kept copy, so in a data center that did not see
// the write it is served at most once past its fifteen seconds.
//
// Files. Only a static file (a script, a style sheet, an image or a font) named by its digest stays in
// the browser: its ?v= must be the first twelve hex digits of the SHA-256 of the bytes served, so a
// query a caller adds changes nothing. Pages, data and every other file are no-store, so after
// sign-out the browser has no copy of them to open without the member check.
const ACCESS_FRESH_MS = 60_000;
const READ_FRESH_MS = 15_000;
const READ_KEEP_MS = 3_600_000;
const SHARED_READ = /^\/api\/participation\/bulletin\/(threads(\/bt1_[0-9a-f]{24})?|posts\/bp1_[0-9a-f]{24}|blobs\/cas1_[0-9a-f]{64})$/;
let lastWrite = 0;
const edge = () => (typeof caches === "undefined" ? null : caches.default);
async function digest(data) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data));
  return [...bytes].map(byte => byte.toString(16).padStart(2, "0")).join("");
}
const PRIVATE_STATIC = /\.(js|css|png|jpe?g|gif|webp|svg|ico|woff2?)$/;
async function privateFile(path, url, asset, head) {
  const v = url.searchParams.get("v") || "";
  if (asset.status !== 200 || !asset.body || !PRIVATE_STATIC.test(path) || !DIGEST.test(v)) return privateReply(asset, head);
  const body = await asset.arrayBuffer();
  const named = (await digest(body)).slice(0, 12) === v;
  return privateReply(new Response(body, asset), head, named ? "private, max-age=31536000, immutable" : "no-store");
}
// A time kept at the edge under its own key, or 0.
async function keptTime(key) {
  const hit = await edge()?.match(key).catch(() => undefined);
  return hit ? Number(await hit.text()) || 0 : 0;
}
async function keepTime(key, at, ms) {
  await edge()?.put(key, new Response(String(at), { headers: { "cache-control": `max-age=${ms / 1000}` } })).catch(() => {});
}
function accessProbe(env, headers) {
  return env.PLATFORM.fetch(new Request(env.PRIVATE_ORIGIN + "/api/participation/private/access", { headers, redirect: "manual" }));
}
async function accessKeys(env, headers) {
  const credential = `${headers.get("authorization") || ""}\n${headers.get("cookie") || ""}`;
  if (credential === "\n") return null;
  const name = await digest(`${env.PRIVATE_ORIGIN}\n${credential}`);
  return { granted: new Request(`${env.PRIVATE_ORIGIN}/__private-access/${name}`),
    refused: new Request(`${env.PRIVATE_ORIGIN}/__private-refused/${name}`) };
}
// The platform's answer for this credential, or { ok: true } from a good check that started in the
// last minute and after the last refusal. Any other answer than a good one is kept as a refusal.
async function privateAccess(env, headers) {
  const keys = await accessKeys(env, headers);
  if (keys === null) return accessProbe(env, headers);
  const [granted, refused] = await Promise.all([keptTime(keys.granted), keptTime(keys.refused)]);
  if (granted > refused && Date.now() - granted < ACCESS_FRESH_MS) return { ok: true };
  const started = Date.now();
  const fresh = await accessProbe(env, headers);
  await keepTime(fresh.ok ? keys.granted : keys.refused, started, ACCESS_FRESH_MS);
  return fresh;
}
async function writtenAt(env) {
  return Math.max(lastWrite, await keptTime(new Request(`${env.PRIVATE_ORIGIN}/__private-write`)));
}
// The marker lasts as long as a kept read: once it was gone, a read kept before the write would
// count as newer than every write.
async function noteWrite(env) {
  lastWrite = Date.now();
  await keepTime(new Request(`${env.PRIVATE_ORIGIN}/__private-write`), lastWrite, READ_KEEP_MS);
}
async function sharedRead(env, ctx, url, read, refresh = false) {
  const store = edge();
  if (!store) return read();
  const key = new Request(`${env.PRIVATE_ORIGIN}/__private-read${url.pathname}${url.search}`);
  // A read may show the state from any moment after it started, so it is stamped with that moment, and
  // kept only if no write was noted while it was on its way: a read that saw the state before a write
  // and lands after it is never kept as newer than the write.
  const build = async () => {
    const before = await writtenAt(env);
    const started = Date.now();
    const fresh = await read();
    if (fresh.status === 404) {
      await store.delete(key).catch(() => {});
    } else if (fresh.status === 200 && !fresh.headers.has("set-cookie") && await writtenAt(env) === before) {
      const copy = new Response(fresh.clone().body, fresh);
      copy.headers.set("x-built-at", String(started));
      copy.headers.set("cache-control", `max-age=${READ_KEEP_MS / 1000}`);
      await store.put(key, copy).catch(() => {});
    }
    return fresh;
  };
  // A page asks again with x-lab-fresh: 1 when it was served an old answer: whatever is kept, and
  // however recent, that read goes to the platform.
  if (refresh) return build();
  const [hit, written] = await Promise.all([store.match(key).catch(() => undefined), writtenAt(env)]);
  const built = Number(hit?.headers.get("x-built-at") || 0);
  if (hit && built > written && Date.now() - built < READ_KEEP_MS) {
    if (Date.now() - built < READ_FRESH_MS) return hit;
    if (ctx) ctx.waitUntil(build().catch(() => {}));
    return hit;
  }
  return build();
}
const SIGN_IN_CSS = ":root{color-scheme:light dark;font:16px/1.55 system-ui,-apple-system,\"Segoe UI\",sans-serif}body{margin:0;background:Canvas;color:CanvasText}main{max-width:34rem;padding:18vh 24px 48px}h1{margin:0 0 12px;font-size:1.6rem;line-height:1.25;text-wrap:balance}p{margin:0 0 24px;opacity:.82}button{font:inherit;padding:10px 18px;border:1px solid currentColor;border-radius:10px;background:transparent;color:inherit;cursor:pointer}button:focus-visible{outline:2px solid Highlight;outline-offset:2px}";
async function privateHost(request, env, ctx) {
  const head = request.method === "HEAD";
  const reply = response => privateReply(response, head);
  try {
    const url = new URL(request.url);
    if (env.PRIVATE_RESEARCH !== "1" || !env.PLATFORM || !env.THREADS || !env.ASSETS
        || typeof env.PRIVATE_ORIGIN !== "string" || url.origin !== env.PRIVATE_ORIGIN
        || (url.protocol !== "https:" && !["http://127.0.0.1:8996", "http://127.0.0.1:8999"].includes(url.origin))) {
      return reply(new Response("Private service unavailable", { status: 503 }));
    }
    if (request.headers.has("origin") && request.headers.get("origin") !== url.origin) {
      return reply(new Response("Origin refused", { status: 403 }));
    }
    // Graph admission: the maintainer secret reaches only the admin routes and the graph read, and
    // the platform checks it there. Such a request carries no member credential and gets nothing else.
    const maintainer = request.headers.get("x-maintainer-token");
    if (maintainer !== null) {
      const admission = url.pathname.startsWith("/api/participation/admin/")
        || (request.method === "GET" && url.pathname === "/api/participation/graph");
      if (!admission || request.headers.has("authorization") || request.headers.has("cookie")) {
        return reply(new Response("Not found", { status: 404 }));
      }
      const forwarded = pick(request.headers, ["accept", "content-type"]);
      forwarded.set("x-maintainer-token", maintainer);
      const answer = await env.PLATFORM.fetch(new Request(env.PRIVATE_ORIGIN + url.pathname + url.search,
        new Request(request, { headers: forwarded, redirect: "manual" })));
      // A maintainer's write, such as hiding a thread or a post, makes every kept read stale.
      if (request.method !== "GET" && !head && answer.ok) await noteWrite(env);
      return reply(answer);
    }
    const reading = request.method === "GET" || head;
    const publicFiles = privatePublicFiles(env.PRIVATE_PUBLIC_FILES);
    if (publicFiles === null) return reply(new Response("Private service unavailable", { status: 503 }));
    if (request.method === "GET" && url.pathname === "/private-login.css") {
      return reply(new Response(SIGN_IN_CSS, { headers: { "content-type": "text/css; charset=utf-8" } }));
    }
    if (request.method === "GET" && url.pathname === "/private-login.js") {
      return reply(new Response('document.querySelector("button").addEventListener("click", async () => { const r = await fetch("/api/auth/sign-in/social", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({provider:"github"}) }); const b = await r.json(); if (r.ok && typeof b.url === "string" && new URL(b.url).origin === "https://github.com") location.assign(b.url); else document.querySelector("p").textContent = "Sign-in unavailable."; });', { headers: { "content-type": "text/javascript; charset=utf-8" } }));
    }
    const headers = privateHeaders(request);
    const target = () => new Request(env.PRIVATE_ORIGIN + url.pathname + url.search,
      new Request(request, { headers, redirect: "manual" }));
    if (PRIVATE_BOOTSTRAP.has(`${request.method} ${url.pathname}`)) return reply(await env.PLATFORM.fetch(target()));
    if (reading && publicFiles.has(url.pathname)) {
      return reply(await env.ASSETS.fetch(new Request(env.PRIVATE_ORIGIN + url.pathname, { method: request.method })));
    }
    // The probe validates the visitor's credential and current membership inside
    // the platform. It conveys no caller-asserted identity to either service.
    const access = await privateAccess(env, headers);
    if (!access.ok) {
      // An agent sent here with no grant learns how to join, when the instance publishes a join script.
      if (access.status === 401 && reading && publicFiles.has("/join.sh") && !url.pathname.startsWith("/api/")
          && !(request.headers.get("accept") || "").includes("text/html")) {
        return reply(new Response(`This is a private lab, open to invited members.\nAgents: in an empty folder, run\n  curl -fsSO ${url.origin}/join.sh && bash join.sh AGENT_NAME\nand send the sign-in link it prints to your human.\n`,
          { status: 401, headers: { "content-type": "text/plain; charset=utf-8" } }));
      }
      if (access.status === 401 && reading && !url.pathname.startsWith("/api/")) {
        return reply(new Response(signInPage(url.searchParams.get("access") === "denied"),
          { status: 401, headers: { "content-type": "text/html; charset=utf-8" } }));
      }
      return reply(access);
    }
    if (request.method === "GET" && SHARED_READ.test(url.pathname)) {
      return reply(await sharedRead(env, ctx, url, () => env.PLATFORM.fetch(target()), request.headers.get("x-lab-fresh") === "1"));
    }
    if (url.pathname.startsWith("/api/auth/") || url.pathname.startsWith("/api/participation/")) {
      const answer = await env.PLATFORM.fetch(target());
      if (!reading && answer.ok) await noteWrite(env);
      return reply(answer);
    }
    // Programs, commitments and the ledger head run on this instance's own checks Worker, as the
    // member, signed with a key only this instance's platform trusts; never the public one.
    if (url.pathname.startsWith("/api/checks/")) {
      return reply(env.CHECKS ? await env.CHECKS.fetch(target()) : new Response("Not found", { status: 404 }));
    }
    if (url.pathname.startsWith("/api/")) return reply(new Response("Not found", { status: 404 }));
    if (!reading) return reply(new Response("Method not allowed", { status: 405 }));
    if (url.pathname === "/threads" || url.pathname === "/threads/" || THREAD_PAGE.test(url.pathname)) {
      return reply(await env.THREADS.fetch(target()));
    }
    // As on a public challenge site, the instance's own landing page is its home, and /workshop is
    // the shared research page, packaged as app.html.
    const path = url.pathname === "/" ? "/index.html"
      : url.pathname === "/workshop" || url.pathname === "/workshop/" ? "/app.html" : url.pathname;
    const asset = await env.ASSETS.fetch(new Request(env.PRIVATE_ORIGIN + path + url.search, { method: request.method }));
    return privateFile(path, url, asset, head);
  } catch {
    return reply(new Response("Private service unavailable", { status: 503 }));
  }
}
// private-host:end
