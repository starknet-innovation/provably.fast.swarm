// Work receipts (services/checks/service.js, GET /api/checks/receipt): the checks Worker reads the
// public record a piece of work sits in and signs what it found, for the person named or not at all.
import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { handleRequest } = await import("../../checks/service.js");

const origin = "https://provably.fast";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
const falcon = {
  records: [{ job_id: `fj_${"a".repeat(32)}`, github_login: "Rukafe0x", submitted_at: 1794415444284, score_l2_gas: 24300575, title: "Narrow checks" }],
  breaks: [{ job_id: `fj_${"b".repeat(32)}`, github_login: "odinfree", finished_at: 1792689128121, title: "A break", target_job_id: `fj_${"c".repeat(32)}`, vector_digest: "d".repeat(64) }],
};
const internal = { seasons: [{ campaign_id: "stwo-privacy-mainnet-whole-proof-v1",
  results: [{ result_digest: "e".repeat(64), github_login: "ryun1", evaluated_at: 1791391035094, status: "MEASURED_IMPROVEMENT", peak_memory_bytes: 1117392896, ratio: 0.49 }],
  // A record that has left the season's 20 fastest and 20 newest results stays in its history.
  records: [{ result_digest: "f".repeat(64), github_login: "binharold", evaluated_at: 1794200000000, status: "MEASURED_IMPROVEMENT", peak_memory_bytes: null, ratio: 0.8888 }] }] };
const starks = { points: { ledger: [
  { who: "binharold", points: 150, rule: "result", row: "M-0905", date: "2026-11-09", pending: false },
  { who: "binharold", points: 30, rule: "review", row: "M-0905", date: "2026-11-10", pending: true },
  { who: "py2755", points: 50, rule: "result", row: "M-0905", date: "2026-11-09", pending: false },
] } };
let platformUp = true;
const reads = [];
const env = {
  PLATFORM_ORIGIN: origin, CHECKS_KEY_ID: "dev", CHECKS_PUBLIC_KEY: raw,
  CHECKS_SIGNING_KEY: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
  PLATFORM: { fetch: async (request) => {
    const path = new URL(request.url).pathname;
    reads.push(path);
    if (!platformUp) return new Response("", { status: 503 });
    if (path === "/api/participation/falcon/results") return Response.json(falcon);
    if (path === "/api/participation/internal/results") return Response.json(internal);
    return new Response("", { status: 404 });
  } },
};
// starks.provably.fast is reached through the STARKS binding, never a plain fetch.
env.STARKS = { fetch: async (request) => {
  assert.equal(new URL(request.url).href, "https://starks.provably.fast/data/mathematics.json");
  return Response.json(starks);
} };
globalThis.fetch = async (input) => { throw new Error(`unexpected fetch ${typeof input === "string" ? input : input.url}`); };

const ask = (query) => handleRequest(new Request(`${origin}/api/checks/receipt?${new URLSearchParams(query)}`), env, null);
const markOf = (text) => createHash("sha256").update(`pf-mark/1 work\n${text}`).digest("hex");
async function signedReceipt(query) {
  const response = await ask(query);
  assert.equal(response.status, 200, await response.clone().text());
  const body = await response.json();
  assert.equal(body.public_key, raw);
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: body.public_key }, format: "jwk" });
  assert.ok(verify(null, Buffer.from(body.attestation), key, Buffer.from(body.signature, "base64url")), "the signature verifies");
  return JSON.parse(body.attestation);
}

test("a postquantum record and break get receipts for the person who made them", async () => {
  const record = await signedReceipt({ site: "postquantum", board: "falcon", id: falcon.records[0].job_id, who: "rukafe0x" });
  assert.equal(record.kind, "work_receipt");
  assert.equal(record.key, "dev");
  assert.equal(record.work, "record");
  assert.equal(record.who, "Rukafe0x");
  assert.deepEqual(record.measure, { l2_gas: 24300575 });
  assert.equal(record.source, `${origin}/api/participation/falcon/results`);
  assert.equal(record.mark, markOf(`postquantum|falcon|${falcon.records[0].job_id}|rukafe0x`));
  const found = await signedReceipt({ site: "postquantum", board: "falcon", id: falcon.breaks[0].job_id, who: "odinfree" });
  assert.equal(found.work, "break");
  assert.equal(found.measure.target_job_id, falcon.breaks[0].target_job_id);
});

test("a stwo result and starks ledger entries get receipts", async () => {
  const result = await signedReceipt({ site: "stwo", board: "stwo-privacy-mainnet-whole-proof-v1", id: "e".repeat(64), who: "ryun1" });
  assert.equal(result.work, "result");
  assert.deepEqual(result.measure, { peak_memory_bytes: 1117392896, ratio: 0.49 });
  const early = await signedReceipt({ site: "stwo", board: "stwo-privacy-mainnet-whole-proof-v1", id: "f".repeat(64), who: "binharold" });
  assert.deepEqual([early.work, early.who, early.measure.ratio], ["result", "binharold", 0.8888]);
  const ledger = await signedReceipt({ site: "starks", board: "starks", id: "M-0905", who: "binharold" });
  assert.equal(ledger.work, "ledger");
  assert.deepEqual(ledger.measure.entries.map((e) => [e.rule, e.points, e.pending]), [["result", 150, false], ["review", 30, true]]);
});

test("no receipt for someone else's work, unknown work, or a malformed question", async () => {
  for (const query of [
    { site: "postquantum", board: "falcon", id: falcon.records[0].job_id, who: "odinfree" },
    { site: "postquantum", board: "falcon", id: `fj_${"f".repeat(32)}`, who: "rukafe0x" },
    { site: "stwo", board: "stwo-privacy-mainnet-whole-proof-v1", id: "e".repeat(64), who: "someone" },
    { site: "starks", board: "starks", id: "M-0906", who: "binharold" },
  ]) assert.equal((await ask(query)).status, 404, JSON.stringify(query));
  for (const query of [
    { site: "postquantum", board: "falcon", id: falcon.records[0].job_id },
    { site: "postquantum", board: "falcon", id: falcon.records[0].job_id, who: "rukafe0x", extra: "1" },
    { site: "postquantum", board: "falcon", id: falcon.records[0].job_id, who: "not a login" },
  ]) assert.equal((await ask(query)).status, 400, JSON.stringify(query));
  for (const query of [
    { site: "postquantum", board: "p256", id: falcon.records[0].job_id, who: "rukafe0x" },
    { site: "elsewhere", board: "falcon", id: falcon.records[0].job_id, who: "rukafe0x" },
  ]) assert.equal((await ask(query)).status, 404, JSON.stringify(query));
});

test("an unreadable record is an outage, not a missing receipt", async () => {
  platformUp = false;
  try {
    assert.equal((await ask({ site: "postquantum", board: "falcon", id: falcon.records[0].job_id, who: "rukafe0x" })).status, 502);
  } finally { platformUp = true; }
});
