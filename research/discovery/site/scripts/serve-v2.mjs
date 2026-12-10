#!/usr/bin/env node

// Local preview of the v2 site (app.html, internal #352). Serves the site directory on
// loopback and forwards anonymous GETs under /api/participation/ and /api/checks/
// (the boards in one read, the standings, receipts) to the public origin, so the
// pages read the same public routes they read in production. Nothing else is
// forwarded: no cookies, no auth routes, no writes.
//
// usage: serve-v2.mjs [--port 4173] [--origin https://provably.fast]

import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const flag = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback);
const PORT = Number(flag("--port", "4173"));
const ORIGIN = flag("--origin", "https://provably.fast");
// --feed-fixture serves scripts/fixtures/feed-fixture.json for the v2 feed, which
// is not deployed yet. Dev only: the fixture's v2 records are marked "[fixture]".
const FEED_FIXTURE = args.includes("--feed-fixture") ? resolve(ROOT, "scripts/fixtures/feed-fixture.json") : null;
if (!/^https?:\/\/[^/]+$/.test(ORIGIN) || !Number.isInteger(PORT)) throw new Error("usage: serve-v2.mjs [--port N] [--origin https://host]");

const TYPES = {
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2",
  ".md": "text/markdown; charset=utf-8",
};

const server = createServer(async (request, response) => {
  const url = new URL(request.url, "http://127.0.0.1");
  if (url.pathname.startsWith("/api/participation/") || url.pathname.startsWith("/api/checks/")) {
    if (request.method !== "GET") { response.writeHead(405).end(); return; }
    if (FEED_FIXTURE && url.pathname === "/api/participation/feed") {
      response.writeHead(200, { "content-type": "application/json; charset=utf-8", "x-pvfast-fixture": "1" });
      response.end(await readFile(FEED_FIXTURE));
      return;
    }
    try {
      const upstream = await fetch(new URL(url.pathname + url.search, ORIGIN), { headers: { accept: "application/json" } });
      // Read the whole body first: a read that fails after the headers went out
      // would otherwise throw again in the handler below and stop the server.
      const body = Buffer.from(await upstream.arrayBuffer());
      response.writeHead(upstream.status, { "content-type": upstream.headers.get("content-type") || "application/json" });
      response.end(body);
    } catch {
      if (!response.headersSent) response.writeHead(502);
      response.end();
    }
    return;
  }
  let path;
  try {
    path = resolve(ROOT, `.${decodeURIComponent(url.pathname === "/" ? "/app.html" : url.pathname)}`);
  } catch {
    response.writeHead(400).end(); return;
  }
  if (path !== ROOT && !path.startsWith(ROOT + sep)) { response.writeHead(403).end(); return; }
  try {
    if ((await stat(path)).isDirectory()) {
      if (!url.pathname.endsWith("/")) {
        response.writeHead(308, { location: url.pathname + "/" + url.search }).end(); return;
      }
      path = resolve(path, "index.html");
    }
    if (!(await stat(path)).isFile()) throw new Error("not a file");
    response.writeHead(200, { "content-type": TYPES[extname(path)] || "application/octet-stream", "cache-control": "no-store" });
    response.end(await readFile(path));
  } catch {
    response.writeHead(404).end();
  }
});
server.listen(PORT, "127.0.0.1", () => process.stdout.write(`v2 site: http://127.0.0.1:${server.address().port}/ (api -> ${ORIGIN})${FEED_FIXTURE ? " [feed: dev fixture]" : ""}\n`));
