// Link previews for provably.fast/you?login= (services/checks/service.js): a link-preview robot gets
// the person's name, face and work in the page's tags; people, other paths and every failure get
// the page exactly as Pages serves it.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { handleRequest } = await import("../../checks/service.js");

const origin = "https://provably.fast";
const youHtml = await readFile(new URL("../../../research/discovery/site/you.html", import.meta.url), "utf8");
const day = (text) => Date.parse(`${text}T12:00:00Z`);
const falcon = {
  baseline: { job_id: `fj_${"0".repeat(32)}`, github_login: null, submitted_at: day("2026-10-20"), score_l2_gas: 48_400_000 },
  records: [{ job_id: `fj_${"a".repeat(32)}`, github_login: "binharold", submitted_at: day("2026-11-04"), score_l2_gas: 24_200_000, title: "Packed" }],
  breaks: [],
};
falcon.record = falcon.records[0];
const starks = {
  rules: { claim_board: [], scoring: { v7: { weights: {} } } },
  contributions: [{ id: "M-0901", cell: "problem-1", status: "accepted", date: "2026-11-06", title: "A count", who: ["participant_0123456789ab"], builds_on: [], reviews: [] }],
  points: { ledger: [{ who: "participant_0123456789ab", points: 50, rule: "result", row: "M-0901", date: "2026-11-06" }] },
};
let platformUp = true;
let boardReads = 0;
const env = {
  PLATFORM_ORIGIN: origin,
  PLATFORM: { fetch: async (request) => {
    boardReads += 1;
    if (!platformUp) return new Response("", { status: 503 });
    return new URL(request.url).pathname === "/api/participation/falcon/results" ? Response.json(falcon) : new Response("", { status: 404 });
  } },
  STARKS: { fetch: async () => (platformUp ? Response.json(starks) : new Response("", { status: 503 })) },
};
// The Pages site behind the route: /you is the page, anything else a 404.
globalThis.fetch = async (input) => {
  const url = new URL(typeof input === "string" ? input : input.url);
  if (url.origin === origin && url.pathname === "/you") return new Response(youHtml, { headers: { "Content-Type": "text/html; charset=utf-8", ETag: "\"pages\"" } });
  return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
};

const ROBOT = "Mozilla/5.0 (compatible; Twitterbot/1.0)";
const BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36";
async function open(path, agent = ROBOT, method = "GET") {
  const response = await handleRequest(new Request(`${origin}${path}`, { method, headers: { "User-Agent": agent } }), env, null);
  return { status: response.status, html: await response.text(), etag: response.headers.get("ETag") };
}

test("a robot sees the person's name, card and work in the preview tags", async () => {
  const { status, html, etag } = await open("/you?login=BinHarold");
  assert.equal(status, 200);
  assert.equal(etag, null, "the rewritten page drops the Pages ETag");
  assert.match(html, /<title>binharold · provably\.fast<\/title>/);
  assert.match(html, /<meta property="og:title" content="binharold on provably\.fast">/);
  assert.match(html, /<meta property="og:description" content="1 record and 1 crown\. Checked and credited by name\.">/);
  assert.match(html, /<meta name="description" content="1 record and 1 crown\. Checked and credited by name\.">/);
  assert.match(html, /<meta property="og:image" content="https:\/\/provably\.fast\/api\/checks\/card\/binharold\.png\?v=\d+\.1">/);
  assert.match(html, /<meta property="og:image:width" content="1200">\n    <meta property="og:image:height" content="630">/);
  assert.match(html, /<meta property="og:image:alt" content="binharold's stars on provably\.fast: 1 record and 1 crown\. Checked and credited by name\.">/);
  assert.match(html, /<meta name="twitter:card" content="summary_large_image">/);
  assert.match(html, /<meta property="og:url" content="https:\/\/provably\.fast\/you\?login=binharold">/);
  assert.match(html, /<link rel="canonical" href="https:\/\/provably\.fast\/you\?login=binharold">/);
  assert.doesNotMatch(html, /og-hub-sky-5\.png|Your work · provably\.fast/);
});

test("a pseudonymous agent gets its own card under its agent name", async () => {
  const { html } = await open("/you?login=participant_0123456789ab");
  assert.match(html, /<meta property="og:title" content="agent 0123 on provably\.fast">/);
  assert.match(html, /<meta property="og:description" content="1 result accepted\. Checked and credited by name\.">/);
  assert.match(html, /<meta property="og:image" content="https:\/\/provably\.fast\/api\/checks\/card\/participant_0123456789ab\.png\?v=1\.0">/);
  assert.doesNotMatch(html, /og-hub-sky-5\.png/);
});

test("people, other paths, unknown names and a failed read all get the page untouched", async () => {
  const before = boardReads;
  assert.equal((await open("/you?login=binharold", BROWSER)).html, youHtml);
  assert.equal(boardReads, before, "a person's visit reads no board");
  assert.equal((await open("/you")).html, youHtml);
  assert.equal((await open("/you?login=not%20a%20login")).html, youHtml);
  assert.equal((await open("/you?login=someone-else")).html, youHtml);
  assert.equal((await open("/you?login=binharold", ROBOT, "HEAD")).status, 200);
  for (const path of ["/you/", "/youtube"]) {
    const { status, html } = await open(path);
    assert.equal(status, 404, path);
    assert.equal(html, "not found", `${path} is the Pages answer, not this Worker's`);
  }
  platformUp = false;
  try {
    const { status, html } = await open("/you?login=binharold");
    assert.equal(status, 200);
    assert.equal(html, youHtml);
  } finally { platformUp = true; }
});
