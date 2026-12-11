// Hardening tests for services/checks (P2-2):
// - MicroPython sandbox stubs mp_js_time_ms and mp_js_ticks_ms to deterministic 0.
// - HEAD /api/checks/weekly.xml returns 200 with identical headers and an empty body.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { runProgram } = await import("../runner.js");
const { handleRequest } = await import("../service.js");

const wasm = await WebAssembly.compile(await readFile(new URL("../vendor/micropython.wasm", import.meta.url)));

test("MicroPython sandbox clock stubs mp_js_time_ms to 0 and mp_js_ticks_ms to deterministic monotonic ticks", async () => {
  const source = [
    "import time",
    "def operate(q):",
    "    t0 = time.time()",
    "    ms0 = time.ticks_ms()",
    "    s = sum(range(20000))",
    "    t1 = time.time()",
    "    ms1 = time.ticks_ms()",
    "    return {'t0': t0, 't1': t1, 'ms0': ms0, 'ms1': ms1, 'diff': time.ticks_diff(ms1, ms0), 's': s}",
    "",
  ].join("\n");
  const first = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(first.status, "OK", first.error);
  assert.equal(first.result.t0, 0);
  assert.equal(first.result.t1, 0);
  assert.equal(first.result.diff, 1);
  // A second run after wall time advances returns the exact same deterministic values.
  await new Promise((resolve) => setTimeout(resolve, 15));
  const second = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(second.status, "OK", second.error);
  assert.deepEqual(second.result, first.result);
});

test("HEAD /api/checks/weekly.xml returns 200 with GET headers and an empty body", async () => {
  const origin = "https://provably.fast";
  const day = (text) => Date.parse(`${text}T12:00:00Z`);
  const job = (c) => `fj_${c.repeat(32)}`;
  const baseline = { job_id: job("0"), github_login: null, submitted_at: day("2026-10-20"), score_l2_gas: 48_400_000 };
  const first = { job_id: job("a"), github_login: "rukafe0x", submitted_at: day("2026-11-03"), score_l2_gas: 36_300_000, title: "Packed checks" };
  const falcon = { baseline, record: first, records: [first], breaks: [] };
  let up = true;
  const env = {
    PLATFORM_ORIGIN: origin,
    PLATFORM: {
      fetch: async (request) => {
        if (!up) return new Response("", { status: 503 });
        const path = new URL(request.url).pathname;
        if (path === "/api/participation/falcon/results") return Response.json(falcon);
        return new Response("", { status: 404 });
      },
    },
    STARKS: { fetch: async () => new Response("", { status: 503 }) },
  };

  const getRes = await handleRequest(new Request(`${origin}/api/checks/weekly.xml`, { method: "GET" }), env, null);
  const headRes = await handleRequest(new Request(`${origin}/api/checks/weekly.xml`, { method: "HEAD" }), env, null);
  assert.equal(getRes.status, 200);
  assert.equal(headRes.status, 200);
  assert.deepEqual([...headRes.headers.entries()].sort(), [...getRes.headers.entries()].sort());
  assert.equal(headRes.headers.get("Content-Type"), "application/rss+xml; charset=utf-8");
  assert.equal(headRes.headers.get("Cache-Control"), "public, max-age=600");
  assert.equal(headRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.match(await getRes.text(), /<rss version="2\.0"/);
  assert.equal(await headRes.text(), "");

  const badQuery = await handleRequest(new Request(`${origin}/api/checks/weekly.xml?x=1`, { method: "HEAD" }), env, null);
  assert.equal(badQuery.status, 400);
  assert.equal(await badQuery.text(), "");

  up = false;
  const down = await handleRequest(new Request(`${origin}/api/checks/weekly.xml`, { method: "HEAD" }), env, null);
  assert.equal(down.status, 502);
  assert.equal(await down.text(), "");

  // Even an unexpected 503 from handleRequest's top-level catch strips the body on HEAD.
  const brokenEnv = {
    get PLATFORM_ORIGIN() { throw new Error("boom"); },
  };
  const errRes = await handleRequest(new Request(`${origin}/api/checks/weekly.xml`, { method: "HEAD" }), brokenEnv, null);
  assert.equal(errRes.status, 503);
  assert.equal(await errRes.text(), "");
  const notFoundHead = await handleRequest(new Request(`${origin}/api/checks/unknown`, { method: "HEAD" }), env, null);
  assert.equal(notFoundHead.status, 404);
  assert.equal(await notFoundHead.text(), "");
});
