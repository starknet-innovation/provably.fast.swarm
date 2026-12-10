// A private instance's checks Worker (services/checks/service.js) reads a program's blobs and the
// ledger head as the caller, since that instance's reads need membership, and names its own key.
// A public checks Worker reads them as no one and names the public key.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { handleRequest, SIGNING_KEY } = await import("../../checks/service.js");
const wasm = await WebAssembly.compile(await readFile(new URL("../../checks/vendor/micropython.wasm", import.meta.url)));
const cas = text => "cas1_" + createHash("sha256").update(text).digest("hex");

test("a private checks Worker reads as the caller and names its own key; a public one reads as no one", async () => {
  const source = "def check(candidate):\n    return {'valid': candidate == 1, 'score': 1}\n";
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const reads = [];
  const platform = { fetch: async request => {
    const path = new URL(request.url).pathname;
    if (path.endsWith("/prepare")) return Response.json({ entry: "check", program_blob_id: cas(source), input_id: cas("1"), author: "participant_fixture" });
    if (path.startsWith("/api/participation/bulletin/blobs/") || path.endsWith("/ledger/head")) {
      reads.push(request.headers.get("Authorization"));
      return path.endsWith("/ledger/head") ? Response.json({ ledger_version: 2, genesis: "g", head: { sequence: 1, event_hash: "0".repeat(64) } }) : new Response(source);
    }
    return Response.json({ recorded: true });
  } };
  const common = { PLATFORM: platform, PLATFORM_ORIGIN: "https://lab.example.test",
    CHECKS_SIGNING_KEY: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64") };
  const lab = { ...common, PRIVATE_RESEARCH: "1", CHECKS_KEY_ID: "lab1", CHECKS_PUBLIC_KEY: raw };
  const call = (cfg, method, path, body) => handleRequest(new Request("https://lab.example.test" + path, {
    method, headers: { Authorization: "Bearer fixture-grant", "Content-Type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}) }), cfg, wasm);
  for (const [cfg, caller] of [[lab, "Bearer fixture-grant"], [common, null]]) {
    reads.length = 0;
    const run = await call(cfg, "POST", `/api/checks/programs/bpg1_${"a".repeat(24)}/runs`, { input_text: "1" });
    assert.equal(run.status, 200, await run.clone().text());
    assert.equal((await call(cfg, "GET", "/api/checks/ledger-head")).status, 200);
    assert.deepEqual(reads, [caller, caller]);
  }
  const key = async cfg => (await (await call(cfg, "GET", "/api/checks/key")).json());
  assert.deepEqual([(await key(lab)).key, (await key(lab)).public_key], ["lab1", raw]);
  assert.deepEqual([(await key(common)).key, (await key(common)).public_key], [SIGNING_KEY.id, SIGNING_KEY.publicKey]);
});
