// Regression tests for P0-3 mathematical forgery attacks against certifyInstance and
// certifyCircleInstance (services/auth/src/object-checks.ts), plus honest valid instances.
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import { CHECKER_VERSION, M31, certifyCircleInstance, certifyInstance, expandCircleWitnesses } from "../src/object-checks.ts";
import worker from "../src/worker.ts";
import { LocalD1Database } from "./local-d1.mjs";

async function loadFixture(name) {
  return JSON.parse(await readFile(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
}

test("forgery 1: unreduced entries in f, g, or domain are rejected", () => {
  // f = g = 0 is a codeword pair (every challenge is explained), except setting f[0] = p
  // previously broke `Fd[0] === f[0]` (0 !== p) and forged every challenge as bad.
  const p = 97;
  const base = {
    p, k: 2, A: 3, domain: [1, 2, 3, 4], f: [0, 0, 0, 0], g: [0, 0, 0, 0],
    challenges: [{ z: 5, witness: [0, 1] }],
  };
  for (const [label, tampered] of [
    ["f[0] = p", { ...base, f: [p, 0, 0, 0] }],
    ["g[0] = p", { ...base, g: [p, 0, 0, 0] }],
    ["f[0] = -1", { ...base, f: [-1, 0, 0, 0] }],
    ["g[1] = p + 3", { ...base, g: [0, p + 3, 0, 0] }],
    ["domain[0] = p", { ...base, domain: [p, 2, 3, 4] }],
    ["domain[0] = -1", { ...base, domain: [-1, 2, 3, 4] }],
    ["non-integer f", { ...base, f: [1.5, 0, 0, 0] }],
  ]) {
    const out = certifyInstance(tampered);
    assert.equal(out.status, "CERTIFIED", label);
    assert.equal(out.certified, 0, label);
    assert.equal(out.failures, 1, label);
    assert.deepEqual(out.first_failures, [[0, "domain, f and g entries must lie in [0, p - 1]"]], label);
  }
});

test("forgery 2: composite and non-prime moduli are rejected outright", () => {
  for (const p of [0, 1, 4, 6, 9, 15, 561, -7, 7.5]) {
    const out = certifyInstance({
      p, k: 2, A: 2, domain: [0, 1, 2], f: [0, 0, 0], g: [0, 0, 0],
      challenges: [{ z: 1, witness: [0, 1] }],
    });
    assert.equal(out.status, "CERTIFIED", `p=${p}`);
    assert.equal(out.certified, 0, `p=${p}`);
    assert.deepEqual(out.first_failures, [[0, "p must be prime"]], `p=${p}`);
  }
  const tooBig = certifyInstance({
    p: 2 ** 31 + 11, k: 2, A: 2, domain: [0, 1, 2], f: [0, 0, 0], g: [0, 0, 0],
    challenges: [{ z: 1, witness: [0, 1] }],
  });
  assert.equal(tooBig.certified, 0);
  assert.deepEqual(tooBig.first_failures, [[0, "p must be below 2^31"]]);

  // Huge p near 2^53 must be rejected in O(1) before running prime(p) trial division.
  for (const hugeP of [2 ** 53 - 111, 2 ** 53 - 2]) {
    const out = certifyInstance({
      p: hugeP, k: 2, A: 2, domain: [0, 1, 2], f: [0, 0, 0], g: [0, 0, 0],
      challenges: [{ z: 1, witness: [0, 1] }],
    });
    assert.equal(out.certified, 0);
    assert.deepEqual(out.first_failures, [[0, "p must be below 2^31"]]);
  }
});

test("forgery 3: negative/out-of-range witness indices and unreduced z are rejected", () => {
  const p = 97;
  const base = {
    p, k: 2, A: 3, domain: [1, 2, 3, 4], f: [0, 0, 0, 1], g: [0, 0, 1, 0],
  };
  const badWitness = certifyInstance({
    ...base,
    challenges: [
      { z: 1, witness: [-1, 0] },
      { z: 2, witness: [0, 4] },
      { z: 3, witness: [0, 1.5] },
      { z: 4, witness: [0, 0] },
    ],
  });
  assert.equal(badWitness.certified, 0);
  assert.equal(badWitness.failures, 4);
  for (const [, reason] of badWitness.first_failures) {
    assert.equal(reason, "the witness must be at most k distinct indices");
  }

  const badZ = certifyInstance({
    ...base,
    challenges: [
      { z: p, witness: [0, 1] },
      { z: p + 1, witness: [0, 1] },
      { z: -1, witness: [0, 1] },
      { z: 1.5, witness: [0, 1] },
    ],
  });
  assert.equal(badZ.certified, 0);
  assert.equal(badZ.failures, 4);
  for (const [, reason] of badZ.first_failures) {
    assert.equal(reason, "challenge z must lie in [0, p - 1]");
  }
});

test("invalid instance parameters (A > n, A < k, k < 1, mismatched lengths, duplicate domain) are rejected", () => {
  const base = {
    p: 97, k: 2, A: 3, domain: [1, 2, 3, 4], f: [0, 0, 0, 0], g: [0, 0, 0, 0],
    challenges: [{ z: 1, witness: [0, 1] }],
  };
  for (const tampered of [
    { ...base, A: 5 },
    { ...base, A: 1 },
    { ...base, k: 0 },
    { ...base, k: 2.5 },
    { ...base, domain: [], f: [], g: [] },
  ]) {
    const out = certifyInstance(tampered);
    assert.equal(out.certified, 0);
    assert.deepEqual(out.first_failures, [[0, "parameters must satisfy 1 <= k <= A <= n"]]);
  }
  const dup = certifyInstance({ ...base, domain: [1, 1, 3, 4] });
  assert.equal(dup.certified, 0);
  assert.deepEqual(dup.first_failures, [[0, "domain must be distinct, words of length n"]]);
  const shortWord = certifyInstance({ ...base, f: [0, 0, 0] });
  assert.equal(shortWord.certified, 0);
  assert.deepEqual(shortWord.first_failures, [[0, "domain must be distinct, words of length n"]]);
});

test("short witnesses (witness.length < k) charge interpolable() work on explained cache misses", () => {
  const p = 2013265921;
  const n = 2048;
  const k = 1024;
  const domain = Array.from({ length: n }, (_, i) => i + 1);
  // Shared agreement set across 200 challenges hits the explained cache and stays within budget
  // (at z = 1 agreement is all n points; at z = 2..200 agreement is the shared prefix 0..n-2).
  const fShared = new Array(n).fill(0);
  const gShared = new Array(n).fill(0);
  fShared[n - 1] = 1;
  gShared[n - 1] = p - 1;
  const sharedChallenges = Array.from({ length: 200 }, (_, i) => ({ z: i + 1, witness: [0] }));
  const sharedOut = certifyInstance({ p, k, A: k + 1, domain, f: fShared, g: gShared, challenges: sharedChallenges });
  assert.equal(sharedOut.status, "CERTIFIED");

  // Distinct agreement sets across many short-witness challenges trigger repeated cache misses
  // (~11.5M each at k = 1024) and exceed WORK_BUDGET before running unbounded interpolable() calls.
  const fDistinct = new Array(n).fill(0);
  const gDistinct = new Array(n).fill(0);
  for (let i = 1; i <= 60; i += 1) {
    // At index i, (f + z*g)[i] === (f + z*g)[0] === 0 iff z === i, producing a distinct S per z.
    fDistinct[i] = i;
    gDistinct[i] = p - 1;
  }
  const distinctChallenges = Array.from({ length: 60 }, (_, i) => ({ z: i + 1, witness: [0] }));
  const distinctOut = certifyInstance({ p, k, A: k + 1, domain, f: fDistinct, g: gDistinct, challenges: distinctChallenges });
  assert.equal(distinctOut.status, "TOO_LARGE");
  assert.equal(distinctOut.certified, 0);
});

test("certifyCircleInstance rejects unreduced f, g, domain_xy, z, and invalid eta", async () => {
  const raw = await loadFixture("circle-n16.json");
  const valid = expandCircleWitnesses(raw);
  assert.equal(certifyCircleInstance(valid).certified, 1);

  for (const [label, tampered] of [
    ["f[0] = M31", { ...valid, f: [M31, ...valid.f.slice(1)] }],
    ["g[0] = -1", { ...valid, g: [-1, ...valid.g.slice(1)] }],
    ["domain_xy unreduced", { ...valid, domain_xy: [[valid.domain_xy[0][0] + M31, valid.domain_xy[0][1]], ...valid.domain_xy.slice(1)] }],
  ]) {
    const out = certifyCircleInstance(tampered);
    assert.equal(out.certified, 0, label);
    assert.deepEqual(out.first_failures, [[0, "domain, f and g entries must lie in [0, M31 - 1]"]], label);
  }
  const badEta = certifyCircleInstance({ ...valid, eta: 0 });
  assert.equal(badEta.certified, 0);
  assert.deepEqual(badEta.first_failures, [[0, "eta must be 1 or -1"]]);

  const badZ = certifyCircleInstance({
    ...valid,
    challenges: [
      { z: M31, witness: valid.challenges[0].witness },
      { z: -1, witness: valid.challenges[0].witness },
    ],
  });
  assert.equal(badZ.certified, 0);
  assert.equal(badZ.failures, 2);
  for (const [, reason] of badZ.first_failures) {
    assert.equal(reason, "challenge z must lie in [0, M31 - 1]");
  }
});

test("honest valid instances (n32, n32-mixed, and A == k) still certify as expected", async () => {
  const full = await loadFixture("proven-instance-n32.json");
  const outFull = certifyInstance(full);
  assert.deepEqual([outFull.status, outFull.listed, outFull.certified, outFull.failures], ["CERTIFIED", 96, 96, 0]);

  const mixed = await loadFixture("proven-instance-n32-mixed.json");
  const outMixed = certifyInstance(mixed);
  assert.deepEqual([outMixed.status, outMixed.listed, outMixed.certified, outMixed.failures], ["CERTIFIED", 56, 50, 6]);

  // A === k is valid (used by B17h); a challenge agreeing on > k points with non-jointly-interpolable
  // f, g certifies, while one agreeing only on k points is explained (never rejected for A == k).
  const p = 97;
  const domain = [1, 2, 3, 4, 5];
  // On indices 0..3: f = [1, 1, 1, 2] (not degree < 2), g = [0, 0, 0, 1]; at z = 96 (-1 mod 97),
  // f + z g = [1, 1, 1, 1] (constant polynomial, degree < 2) on 4 >= A = 2 points.
  const eqAK = certifyInstance({
    p, k: 2, A: 2, domain, f: [1, 1, 1, 2, 0], g: [0, 0, 0, 1, 0],
    challenges: [{ z: p - 1, witness: [0, 1] }],
  });
  assert.deepEqual([eqAK.status, eqAK.certified, eqAK.strict, eqAK.failures], ["CERTIFIED", 1, 1, 0]);
  assert.equal(eqAK.checker_version, CHECKER_VERSION);
  assert.equal(CHECKER_VERSION, 2);
});

test("stale pre-fix cached CERTIFIED rows in bulletin_certification are recertified on reattach", async () => {
  const origin = "http://127.0.0.1:8996";
  const database = new LocalD1Database();
  const env = {
    DB: database, AUTH_ENV: "development", AUTH_ORIGIN: origin,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    PARTICIPATION_PUBLISH_SECRET: "fixture-maintainer-secret-0000000000000000",
    CF_VERSION_METADATA: { id: "fixture-deployment", tag: "test", timestamp: "2026-09-08T00:00:00.000Z" },
    ASSETS: { fetch: async () => new Response("", { status: 404 }) },
  };
  try {
    for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter((n) => n.endsWith(".sql")).sort()) {
      const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
      await env.DB.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
    }
    const call = (path, { method = "GET", token, body } = {}) => worker.fetch(new Request(`${origin}${path}`, {
      method,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        "cf-connecting-ip": "192.0.2.13",
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    }), env);
    const grantRes = await call("/api/auth/anonymous/token", {
      method: "POST", body: { client_id: "pvfast-cli" },
    });
    assert.equal(grantRes.status, 200, await grantRes.clone().text());
    const { access_token: token } = await grantRes.json();
    const threadRes = await call("/api/participation/bulletin/threads", {
      method: "POST", token,
      body: { title: "Cache check", topic: "MATHEMATICS", body: "Testing cache version.", idempotency_key: "cache-t1" },
    });
    assert.equal(threadRes.status, 201, await threadRes.clone().text());
    const { thread_id: threadId } = await threadRes.json();

    // Upload a forged unreduced f[0] = p blob, then plant a stale pre-fix CERTIFIED row (no checker_version).
    const p = 97;
    const forged = {
      p, k: 2, A: 3, domain: [1, 2, 3, 4], f: [p, 0, 0, 0], g: [0, 0, 0, 0],
      challenges: [{ z: 5, witness: [0, 1] }],
    };
    const blobRes = await call("/api/participation/bulletin/blobs", {
      method: "POST", token,
      body: { media_type: "application/json", content: JSON.stringify(forged) },
    });
    assert.equal(blobRes.status, 201, await blobRes.clone().text());
    const { blob_id: blobId } = await blobRes.json();

    const preFixResult = { status: "CERTIFIED", p, n: 4, k: 2, A: 3, listed: 1, certified: 1, strict: 0, failures: 0, first_failures: [] };
    await env.DB.prepare(
      "INSERT INTO bulletin_certification (blob_id, status, p, n, k, agreement, listed, certified, failures, result_json, created_at) "
      + "VALUES (?, 'CERTIFIED', ?, 4, 2, 3, 1, 1, 0, ?, 1700000000000)",
    ).bind(blobId, p, JSON.stringify(preFixResult)).run();

    // Attaching the blob must NOT trust the stale pre-fix row; it must recertify and overwrite the cached row.
    const postRes = await call(`/api/participation/bulletin/threads/${threadId}/posts`, {
      method: "POST", token,
      body: {
        body: "Reattaching forged blob.", idempotency_key: "cache-p1",
        parts: [{ kind: "blob", blob_id: blobId, name: "forged.json", type: "proven/BadChallengeInstance@1" }],
      },
    });
    assert.equal(postRes.status, 201, await postRes.clone().text());
    const thread = await (await call(`/api/participation/bulletin/threads/${threadId}`)).json();
    const cert = thread.posts.at(-1).parts[0].certification;
    assert.equal(cert.certified, 0);
    assert.equal(cert.checker_version, CHECKER_VERSION);
    assert.deepEqual(cert.first_failures, [[0, "domain, f and g entries must lie in [0, p - 1]"]]);

    // The cached DB row itself must now reflect the v2 rejection while preserving original created_at.
    const row = await env.DB.prepare(
      "SELECT status, certified, failures, result_json, created_at FROM bulletin_certification WHERE blob_id = ?",
    ).bind(blobId).first();
    assert.equal(row.status, "CERTIFIED");
    assert.equal(row.certified, 0);
    assert.equal(row.failures, 1);
    assert.equal(row.created_at, 1700000000000);
    assert.equal(JSON.parse(row.result_json).checker_version, CHECKER_VERSION);
  } finally {
    database.close();
  }
});
