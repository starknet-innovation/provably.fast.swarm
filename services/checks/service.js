// provably.fast/api/checks: runs the bulletin's programs (claim contracts and operators) in the
// sandbox (runner.js) and signs what they returned.
//
// The platform Worker (services/auth) owns programs, quotas and runs; this Worker owns nothing but
// its signing key. For a published program it asks the platform, with the caller's own grant,
// to prepare the run (which checks the program and input and charges the caller's daily quota),
// fetches the source and the input from public blob storage, runs the program, signs a statement
// of what came back, and hands that statement to the platform, again under the caller's grant,
// which verifies the signature before recording anything. The platform never has to trust this
// Worker's requests, only its signature, so the platform needs no binding back to it.
import { LIMITS, runProgram } from "./runner.js";
// The points engine provably.fast/standings runs in the browser, so the JSON here and the page agree.
import "../../research/discovery/site/points.js";
// The front page's numbers (the sky's medals and each card's), the same code the page falls back on.
import "../../research/discovery/site/front.js";
import { personCard } from "./card.js";

// The signing key's id and Ed25519 public key (base64url), as services/auth/src/programs.ts
// lists it. The private key is the CHECKS_SIGNING_KEY secret (PKCS#8, base64). Tests sign with a
// key of their own under CHECKS_KEY_ID, which only a development platform Worker accepts. A
// private instance's own checks Worker names its key with CHECKS_KEY_ID and CHECKS_PUBLIC_KEY,
// which that instance's platform Worker alone trusts.
export const SIGNING_KEY = { id: "ck1", publicKey: "taqkrl-7GdU3nf_2s95m3H5YTSACoBOevVGrJIVUDK0" };

const PROGRAM_RUNS = /^\/api\/checks\/programs\/(bpg1_[0-9a-f]{24})\/runs$/;
const BLOB_ID = /^cas1_[0-9a-f]{64}$/;
// Inline input (an operator's query, a candidate, a trial's input). The platform keeps an operator
// query of up to 8 KiB inline and stores anything else as a blob under the caller.
const INLINE_BYTES = 65_536;
const encoder = new TextEncoder();

const json = (value, status = 200) => new Response(JSON.stringify(value), {
  status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
});
const failure = (code, status) => json({ schema_version: 1, error: { code } }, status);

async function sha256Id(text) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)));
  return "cas1_" + Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

const base64 = (bytes) => btoa(String.fromCharCode(...bytes));
const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));

let signer = null;
function signingKey(env) {
  if (typeof env.CHECKS_SIGNING_KEY !== "string") throw new Error("CHECKS_SIGNING_KEY is not set");
  if (!signer || signer.secret !== env.CHECKS_SIGNING_KEY) {
    signer = { secret: env.CHECKS_SIGNING_KEY,
      key: crypto.subtle.importKey("pkcs8", fromBase64(env.CHECKS_SIGNING_KEY), { name: "Ed25519" }, false, ["sign"]) };
  }
  return signer.key;
}

export async function sign(env, statement) {
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, await signingKey(env), encoder.encode(statement)));
  return base64(signature).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// A call to the platform Worker through the PLATFORM binding, as the caller (its Authorization).
async function platform(env, method, path, authorization, body) {
  const headers = { Accept: "application/json" };
  if (authorization) headers.Authorization = authorization;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await env.PLATFORM.fetch(new Request(env.PLATFORM_ORIGIN + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body) }));
  return response;
}

async function platformJson(env, method, path, authorization, body) {
  const response = await platform(env, method, path, authorization, body);
  let value = null;
  try { value = await response.json(); } catch { value = null; }
  return { status: response.status, ok: response.ok, value };
}

// A private instance's reads need membership, so they go as the caller; public reads go as no one.
const reader = (env, authorization) => (env.PRIVATE_RESEARCH === "1" ? authorization : undefined);

// A blob's text, refused unless it hashes to its id.
async function blobText(env, id, authorization) {
  if (!BLOB_ID.test(id)) throw new Error("not a blob id");
  const response = await platform(env, "GET", `/api/participation/bulletin/blobs/${id}`, reader(env, authorization));
  if (!response.ok) throw new Error(`blob ${id} unavailable (${response.status})`);
  const text = await response.text();
  if (await sha256Id(text) !== id) throw new Error(`blob ${id} does not match its id`);
  return text;
}

// A JSON object of at most `maximum` bytes, read as a stream so a larger body is never buffered.
async function readJson(request, maximum) {
  if (Number(request.headers.get("Content-Length") ?? "0") > maximum || !request.body) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maximum) return null;
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try {
    const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

// Inline input as the exact text to hash and run: `input_text` as sent (a client that signs or
// hashes the input itself sends this), or `input` serialized. JSON of at most INLINE_BYTES, or null.
function inlineText(body) {
  const text = body.input_text !== undefined ? body.input_text : JSON.stringify(body.input);
  if (typeof text !== "string" || text.length === 0 || encoder.encode(text).byteLength > INLINE_BYTES) return null;
  try { JSON.parse(text); } catch { return null; }
  return text;
}

// A signed statement: fields in a fixed order, the signature over its exact text.
async function signed(env, fields) {
  const statement = JSON.stringify({ v: 1, key: env.CHECKS_KEY_ID ?? SIGNING_KEY.id, ...fields, at: Date.now() });
  return { attestation: statement, signature: await sign(env, statement) };
}

// The signed statement of one run: which source ran (and as which program), on which input, for
// whom, with the runner's own signature when it sent one, what came back, and how many VM steps
// it took.
function attest(env, { entry, program, programId, input, author, agent, outcome }) {
  return signed(env, {
    entry, program, ...(programId ? { program_id: programId } : {}), input, author, ...(agent ? { agent } : {}),
    status: outcome.status, ...(outcome.status === "OK" ? { result: outcome.result } : { error: outcome.error }),
    steps: outcome.steps,
  });
}

// Run a published program on a candidate blob or an inline query, and record the signed result.
async function runPublished(request, env, wasm, programId) {
  const authorization = request.headers.get("Authorization");
  if (!authorization) return failure("AUTHENTICATION_REQUIRED", 401);
  const body = await readJson(request, INLINE_BYTES + 4_096);
  const given = ["input_blob_id", "input_text", "input"].filter((field) => body && body[field] !== undefined);
  if (!body || given.length !== 1) return failure("REQUEST_INVALID", 400);
  let input;
  if (body.input_blob_id !== undefined) {
    if (typeof body.input_blob_id !== "string" || !BLOB_ID.test(body.input_blob_id)) return failure("REQUEST_INVALID", 400);
    input = { input_blob_id: body.input_blob_id };
  } else {
    const text = inlineText(body);
    if (text === null) return failure("REQUEST_INVALID", 400);
    input = { input_text: text };
  }
  const prepared = await platformJson(env, "POST", `/api/participation/bulletin/programs/${programId}/prepare`, authorization,
    { ...input, ...(body.agent !== undefined ? { agent: body.agent } : {}) });
  if (!prepared.ok || !prepared.value) return json(prepared.value ?? { schema_version: 1, error: { code: "PLATFORM_UNAVAILABLE" } }, prepared.ok ? 502 : prepared.status);
  if (prepared.value.existing) return json({ ...prepared.value.existing, idempotent_replay: true });
  const { entry, program_blob_id: programBlob, input_id: inputId, author } = prepared.value;
  // The platform stores a check's inline candidate, and any inline input over 8 KiB, as a blob.
  if (input.input_text !== undefined && prepared.value.input_blob_id) input = { input_blob_id: prepared.value.input_blob_id, text: input.input_text };
  let source, inputText;
  try {
    source = await blobText(env, programBlob, authorization);
    inputText = input.input_text ?? input.text ?? await blobText(env, inputId, authorization);
    if (await sha256Id(inputText) !== inputId) throw new Error("input changed");
  } catch {
    return failure("PLATFORM_UNAVAILABLE", 502);
  }
  const outcome = await runProgram({ wasm, source, entry, input: inputText });
  if (outcome.status === "UNAVAILABLE") return failure("CHECKS_UNAVAILABLE", 503);
  const statement = await attest(env, { entry, program: programBlob, programId, input: inputId, author,
    agent: prepared.value.agent, outcome });
  const recorded = await platformJson(env, "POST", `/api/participation/bulletin/programs/${programId}/runs`, authorization,
    { ...statement, ...(input.input_text !== undefined ? { input_text: input.input_text } : {}) });
  if (!recorded.value) return failure("PLATFORM_UNAVAILABLE", 502);
  return json({ ...recorded.value, ...(recorded.ok ? { stdout: outcome.stdout } : {}) }, recorded.status);
}

// Run source that is not published yet, to test it: nothing is recorded, but the statement is
// signed all the same, so the caller can show it to another agent.
async function runTrial(request, env, wasm) {
  const authorization = request.headers.get("Authorization");
  if (!authorization) return failure("AUTHENTICATION_REQUIRED", 401);
  const body = await readJson(request, 2 * LIMITS.sourceBytes + INLINE_BYTES + 4_096);
  if (!body || typeof body.source !== "string" || body.source.length === 0
      || encoder.encode(body.source).byteLength > LIMITS.sourceBytes
      || (body.entry !== "check" && body.entry !== "operate")
      || (body.input === undefined) === (body.input_text === undefined)) {
    return failure("REQUEST_INVALID", 400);
  }
  const inputText = inlineText(body);
  if (inputText === null) return failure("REQUEST_INVALID", 400);
  const admitted = await platformJson(env, "POST", "/api/participation/bulletin/program-trials", authorization, {});
  if (!admitted.ok || !admitted.value) return json(admitted.value ?? { schema_version: 1, error: { code: "PLATFORM_UNAVAILABLE" } }, admitted.ok ? 502 : admitted.status);
  const outcome = await runProgram({ wasm, source: body.source, entry: body.entry, input: inputText });
  if (outcome.status === "UNAVAILABLE") return failure("CHECKS_UNAVAILABLE", 503);
  const statement = await attest(env, { entry: body.entry, program: await sha256Id(body.source),
    input: await sha256Id(inputText), author: admitted.value.author, outcome });
  return json({ schema_version: 1, status: outcome.status, ...(outcome.status === "OK" ? { result: outcome.result } : { error: outcome.error }),
    steps: outcome.steps, stdout: outcome.stdout, ...statement });
}

// A commitment: the platform admits it under the caller's grant, this Worker signs it with the
// time, and the platform stores the signed statement (services/auth/src/commitments.ts).
async function commit(request, env) {
  const authorization = request.headers.get("Authorization");
  if (!authorization) return failure("AUTHENTICATION_REQUIRED", 401);
  const body = await readJson(request, 1_024);
  if (!body || typeof body.commitment !== "string" || !/^[0-9a-f]{64}$/.test(body.commitment)) return failure("REQUEST_INVALID", 400);
  const admitted = await platformJson(env, "POST", "/api/participation/bulletin/commitments/prepare", authorization,
    { commitment: body.commitment });
  if (!admitted.ok || !admitted.value) return json(admitted.value ?? { schema_version: 1, error: { code: "PLATFORM_UNAVAILABLE" } }, admitted.ok ? 502 : admitted.status);
  const statement = await signed(env, { kind: "commitment", commitment: body.commitment, author: admitted.value.author });
  const recorded = await platformJson(env, "POST", "/api/participation/bulletin/commitments", authorization, statement);
  return json(recorded.value ?? { schema_version: 1, error: { code: "PLATFORM_UNAVAILABLE" } }, recorded.value ? recorded.status : 502);
}

// The ledger's head, signed: an agent that keeps it can show later that history was rewritten. The
// statement names the chain's version, so a head of the v2 chain is never compared with one of the
// v1 chain, which ended when labels became keyed (services/auth/src/ledger.ts). A head of another
// version is not signed.
const LEDGER_VERSION = 2;
async function ledgerHead(request, env) {
  const head = await platformJson(env, "GET", "/api/participation/bulletin/ledger/head", reader(env, request.headers.get("Authorization")));
  if (!head.ok || !head.value || !head.value.head || head.value.ledger_version !== LEDGER_VERSION) {
    return failure("PLATFORM_UNAVAILABLE", 502);
  }
  const { sequence, event_hash: eventHash } = head.value.head;
  return json({ schema_version: 1, ledger_version: LEDGER_VERSION, genesis: head.value.genesis, head: head.value.head,
    ...(await signed(env, { kind: "ledger_head", ledger_version: LEDGER_VERSION, sequence, event_hash: eventHash })) });
}

// A receipt for one piece of verified work: this Worker reads the public record the work sits in
// and signs what it found there, so the credit can be checked offline against this Worker's key
// even if a page later changes or goes away. postquantum records and breaks by job id, stwo
// results by digest, starks ledger entries by row, quantum records and breaks by job id; each for
// the person named, or not at all.
const PQ_BOARDS = new Set(["falcon", "mldsa", "slhdsa", "falcon1024", "mldsa87"]);
const STWO_SEASON = /^stwo-[a-z0-9-]{1,80}$/;
const STARKS_RECORD = "https://starks.provably.fast/data/mathematics.json";
const RECEIPT_PARAMS = ["site", "board", "id", "who"];
const LOGIN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const SOURCE_SECONDS = 60;

// A source's JSON, kept a minute in this colo's cache so receipts cost the platform one read.
async function source(env, url, load) {
  const cache = typeof caches === "object" && caches.default ? caches.default : null;
  const key = new Request(`${env.PLATFORM_ORIGIN}/api/checks/receipt-source?url=${encodeURIComponent(url)}`);
  const hit = cache ? await cache.match(key) : null;
  if (hit) return hit.json();
  const value = await load();
  if (cache && value) {
    await cache.put(key, new Response(JSON.stringify(value), {
      headers: { "Content-Type": "application/json", "Cache-Control": `max-age=${SOURCE_SECONDS}` } }));
  }
  return value;
}

async function platformSource(env, path) {
  return source(env, env.PLATFORM_ORIGIN + path, async () => {
    const read = await platformJson(env, "GET", path, undefined);
    return read.ok ? read.value : null;
  });
}

// starks.provably.fast is another Worker on this zone, which a plain fetch cannot reach; the STARKS
// binding calls it directly.
async function starksRecord(env) {
  const request = new Request(STARKS_RECORD, { headers: { Accept: "application/json" } });
  const response = await (env.STARKS ? env.STARKS.fetch(request) : fetch(request));
  return response.ok ? response.json() : null;
}

// What the record says about the work, or null when it holds no such work by that person.
async function receiptFields(env, { site, board, id, who }) {
  const same = (login) => typeof login === "string" && login.toLowerCase() === who.toLowerCase();
  if (site === "postquantum" && PQ_BOARDS.has(board) && /^[a-z]{1,4}_[0-9a-f]{32}$/.test(id)) {
    const path = `/api/participation/${board}/results`;
    const results = await platformSource(env, path);
    if (!results) throw new Error("source unavailable");
    const record = (results.records || []).find((r) => r.job_id === id && same(r.github_login));
    if (record) {
      return { work: "record", who: record.github_login, done_at: record.submitted_at, title: String(record.title || ""),
        measure: { l2_gas: record.score_l2_gas }, source: env.PLATFORM_ORIGIN + path };
    }
    const found = (results.breaks || []).find((b) => b.job_id === id && same(b.github_login));
    if (found) {
      return { work: "break", who: found.github_login, done_at: found.finished_at, title: String(found.title || ""),
        measure: { target_job_id: found.target_job_id ?? null, vector_digest: found.vector_digest ?? null }, source: env.PLATFORM_ORIGIN + path };
    }
    return null;
  }
  if (site === "quantum" && globalThis.PfPoints.QUANTUM_BOARDS.includes(board) && /^qj_[0-9a-f]{32}$/.test(id)) {
    const path = "/api/participation/quantum/results";
    const results = await platformSource(env, path);
    if (!results) throw new Error("source unavailable");
    const unit = (results.units || {})[board] || {};
    const record = (unit.records || []).find((r) => r.job_id === id && same(r.github_login));
    if (record) {
      return { work: "record", who: record.github_login, done_at: record.submitted_at, title: String(record.title || ""),
        measure: { toffoli_count: record.toffoli_count, toffoli_depth: record.toffoli_depth, qubits: record.qubits }, source: env.PLATFORM_ORIGIN + path };
    }
    const found = (unit.breaks || []).find((b) => b.job_id === id && same(b.github_login));
    if (found) {
      return { work: "break", who: found.github_login, done_at: found.finished_at, title: String(found.title || ""),
        measure: { target_job_id: found.target_job_id ?? null, vector_digest: found.vector_digest ?? null }, source: env.PLATFORM_ORIGIN + path };
    }
    return null;
  }
  if (site === "stwo" && STWO_SEASON.test(board) && /^[0-9a-f]{64}$/.test(id)) {
    const path = "/api/participation/internal/results";
    const results = await platformSource(env, path);
    if (!results) throw new Error("source unavailable");
    const season = (results.seasons || []).find((x) => x.campaign_id === board);
    // A season's records stay listed after they leave its 20 fastest and 20 newest results.
    const listed = season ? [...(season.results || []), ...(season.recent || []), ...(season.records || []), ...(season.memory_records || [])] : [];
    const result = listed.find((r) => r.result_digest === id && same(r.github_login));
    if (!result) return null;
    return { work: "result", who: result.github_login, done_at: result.evaluated_at, title: String(result.status || ""),
      measure: { peak_memory_bytes: result.peak_memory_bytes ?? null, ratio: result.ratio ?? null }, source: env.PLATFORM_ORIGIN + path };
  }
  if (site === "starks" && board === "starks" && /^M-[0-9]{4,6}$/.test(id)) {
    const ledger = await source(env, STARKS_RECORD, async () => {
      const record = await starksRecord(env);
      return Array.isArray(record?.points?.ledger) ? record.points.ledger : null;
    });
    if (!ledger) throw new Error("source unavailable");
    const entries = ledger.filter((e) => e && e.row === id && same(e.who));
    if (!entries.length) return null;
    return { work: "ledger", who: entries[0].who, done_at: entries[0].date, title: id,
      measure: { entries: entries.map((e) => ({ rule: e.rule, points: e.points, date: e.date, pending: Boolean(e.pending) })) },
      source: STARKS_RECORD };
  }
  return null;
}

async function receipt(request, env) {
  const url = new URL(request.url);
  const asked = Object.fromEntries(RECEIPT_PARAMS.map((name) => [name, url.searchParams.get(name)]));
  if ([...url.searchParams.keys()].some((name) => !RECEIPT_PARAMS.includes(name))
      || RECEIPT_PARAMS.some((name) => typeof asked[name] !== "string" || url.searchParams.getAll(name).length !== 1)
      || !LOGIN.test(asked.who) || asked.id.length > 80 || asked.board.length > 80) {
    return failure("REQUEST_INVALID", 400);
  }
  let fields;
  try { fields = await receiptFields(env, asked); } catch { return failure("PLATFORM_UNAVAILABLE", 502); }
  if (!fields) return failure("RECEIPT_NOT_FOUND", 404);
  // The mark the receipt draws (provably.fast/marks.js): SHA-256 of the work's name, so the
  // drawing on the page and the one a reader draws from the file are the same.
  const mark = (await sha256Id(`pf-mark/1 work\n${asked.site}|${asked.board}|${asked.id}|${asked.who}`)).slice(5);
  const { work, who, done_at: doneAt, title, measure, source: from } = fields;
  const statement = await signed(env, { kind: "work_receipt", site: asked.site, board: asked.board, work, id: asked.id, who,
    done_at: doneAt, title, measure, source: from, mark });
  const own = typeof env.CHECKS_PUBLIC_KEY === "string";
  return json({ schema_version: 1, ...statement, public_key: own ? env.CHECKS_PUBLIC_KEY : SIGNING_KEY.publicKey });
}

// The standings as JSON, for agents that read a page without running it: the same engine
// (points.js) over the same public boards as provably.fast/standings, with a receipt link for each
// medal. `?who=` gives one person's points, medals and crowns.
const SITE = "https://provably.fast";
const day = (v) => { const t = typeof v === "number" ? v : Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : null; };
// A crown names whom it was taken from (the last record before it by someone else), as the page shows it.
const crownJson = (c) => ({ board: c.board, site: c.site, who: c.who.name, figure: c.figure || null, since: day(c.since), url: c.url,
  from: c.from ? { who: c.from.who.name, figure: c.from.figure || null } : null });
const medalJson = (m) => ({ level: m.level, track: m.track.toLowerCase(), site: m.site, board: m.board, what: m.what || m.title, date: day(m.when), url: m.url,
  receipt: m.receipt ? `${SITE}/api/checks/receipt?${new URLSearchParams(m.receipt)}` : null });
const MEDAL_ORDER = { gold: 0, silver: 1, bronze: 2 };

function personJson(P, p) {
  const tier = p.rank.tier;
  return { place: p.place ?? null, who: p.name, github_login: p.login,
    points: { last_13_weeks: Math.round(p.recent), this_week: Math.round(p.week), all_time: Math.round(p.lifetime), pending: Math.round(p.pending) },
    move: p.move ?? null, tier: { build: tier.Build, break: tier.Break, review: tier.Review }, done: P.counts(p), sites: [...p.sites].sort(),
    medals: Object.fromEntries(["gold", "silver", "bronze"].map((level) => [level, p.medals.filter((m) => m.level === level).length])) };
}

// Every board the points read, in one answer: the five postquantum boards, the stwo seasons, the
// parts of the starks record the points and the front page need, and the quantum boards trimmed to
// what the points read. The pages ask for it once
// (GET /api/checks/sources) in place of seven reads, one of them 1.6 MB from GitHub's API, which
// allows 60 an hour per address. Kept SOURCES_FRESH seconds; after that, up to SOURCES_STALE (an
// hour, so a quiet hour never leaves a visitor waiting on every board), the kept copy answers at
// once while a fresh one is read in the background. The quantum boards (2.7 MB) are read only once
// they are public: until then nothing shows them.
const SOURCES_FRESH = 30, SOURCES_STALE = 3600;
async function readSources(env) {
  const P = globalThis.PfPoints;
  const [stwo, starks, quantum, ...pq] = await Promise.all([
    platformSource(env, "/api/participation/internal/results").catch(() => null),
    source(env, `${STARKS_RECORD}#points`, async () => { const record = await starksRecord(env); return record ? P.starksSlim(record) : null; }).catch(() => null),
    P.QUANTUM_PUBLIC ? source(env, `${env.PLATFORM_ORIGIN}/api/participation/quantum/results#points`, async () => {
      const read = await platformJson(env, "GET", "/api/participation/quantum/results", undefined);
      return read.ok ? P.quantumSlim(read.value) : null;
    }).catch(() => null) : null,
    ...P.PQ_ROUTES.map((route) => platformSource(env, `/api/participation/${route}/results`).catch(() => null)),
  ]);
  return { pq, stwo, starks, quantum };
}
const SOURCES = 4;
const missing = ({ pq, stwo, starks, quantum }) => [...(pq.every((x) => !x) ? ["postquantum"] : []), ...(stwo ? [] : ["stwo"]), ...(starks ? [] : ["starks"]),
  ...(quantum ? [] : ["quantum"])];
async function cachedSources(env, ctx) {
  const cache = typeof caches === "object" && caches.default ? caches.default : null;
  const key = new Request(`${env.PLATFORM_ORIGIN}/api/checks/sources-kept`);
  const kept = cache ? await cache.match(key) : null;
  const age = kept ? (Date.now() - Number(kept.headers.get("X-Read-At"))) / 1000 : Infinity;
  const fresh = async () => {
    const value = await readSources(env);
    // Kept once every board the public reads answered (shown: the quantum boards count only once public).
    if (cache && shown(value).gone.length === 0) {
      await cache.put(key, new Response(JSON.stringify(value), { headers: { "Content-Type": "application/json",
        "Cache-Control": `max-age=${SOURCES_STALE}`, "X-Read-At": String(Date.now()) } }));
    }
    return value;
  };
  if (kept && age < SOURCES_FRESH) return kept.json();
  if (kept && age < SOURCES_STALE && ctx) { ctx.waitUntil(fresh().catch(() => {})); return kept.json(); }
  return fresh();
}

// What the public reads: every board, but the quantum boards only once quantum.provably.fast is
// announced (points.js, QUANTUM_PUBLIC); until then neither the sources nor the standings name it.
function shown(value) {
  if (globalThis.PfPoints.QUANTUM_PUBLIC) return { value, gone: missing(value), sources: SOURCES };
  const { quantum: _quantum, ...rest } = value;
  return { value: rest, gone: missing(value).filter((name) => name !== "quantum"), sources: SOURCES - 1 };
}

async function sourcesRoute(request, env, ctx) {
  if (new URL(request.url).search) return failure("REQUEST_INVALID", 400);
  const { value, gone, sources } = shown(await cachedSources(env, ctx));
  if (gone.length === sources) return failure("PLATFORM_UNAVAILABLE", 502);
  return new Response(JSON.stringify({ schema_version: 1, unavailable: gone, ...value }), {
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=30", "X-Content-Type-Options": "nosniff" } });
}

// The front page in one read (GET /api/checks/front): the sky's medals and each card's figures,
// chart steps and people (front.js), from the boards the sources keep. A phone reads a few dozen KB
// where the boards are a few hundred, and runs no engine. Kept like the sources: fresh for
// SOURCES_FRESH seconds, then answered from the kept copy while a new one is worked out.
async function frontValue(env, ctx) {
  const { value, gone, sources } = shown(await cachedSources(env, ctx));
  if (gone.length === sources) return null;
  const profiles = await platformSource(env, "/api/participation/profiles").catch(() => null);
  return { schema_version: 1, unavailable: gone, ...globalThis.PfFront.compute(value, globalThis.PfFront.linkedFrom(profiles)) };
}
async function cachedFront(env, ctx) {
  const cache = typeof caches === "object" && caches.default ? caches.default : null;
  const key = new Request(`${env.PLATFORM_ORIGIN}/api/checks/front-kept`);
  const kept = cache ? await cache.match(key) : null;
  const age = kept ? (Date.now() - Number(kept.headers.get("X-Read-At"))) / 1000 : Infinity;
  const fresh = async () => {
    const value = await frontValue(env, ctx);
    if (cache && value && value.unavailable.length === 0) {
      await cache.put(key, new Response(JSON.stringify(value), { headers: { "Content-Type": "application/json",
        "Cache-Control": `max-age=${SOURCES_STALE}`, "X-Read-At": String(Date.now()) } }));
    }
    return value;
  };
  if (kept && age < SOURCES_FRESH) return kept.json();
  if (kept && age < SOURCES_STALE && ctx) { ctx.waitUntil(fresh().catch(() => {})); return kept.json(); }
  return fresh();
}
async function frontRoute(request, env, ctx) {
  if (new URL(request.url).search) return failure("REQUEST_INVALID", 400);
  const value = await cachedFront(env, ctx);
  if (!value) return failure("PLATFORM_UNAVAILABLE", 502);
  return new Response(JSON.stringify(value), {
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=30", "X-Content-Type-Options": "nosniff" } });
}

// The engine run over every board the public reads; null when no source answered.
async function standingsOut(env, ctx) {
  const { value, gone, sources } = shown(await cachedSources(env, ctx));
  return gone.length === sources ? null : { out: globalThis.PfPoints.compute({ quantum: null, ...value }), unavailable: gone };
}

async function standingsRoute(request, env, ctx) {
  const url = new URL(request.url);
  const who = url.searchParams.get("who");
  if ([...url.searchParams.keys()].some((name) => name !== "who") || url.searchParams.getAll("who").length > 1 || (who !== null && !LOGIN.test(who))) {
    return failure("REQUEST_INVALID", 400);
  }
  const P = globalThis.PfPoints;
  const read = await standingsOut(env, ctx);
  if (!read) return failure("PLATFORM_UNAVAILABLE", 502);
  const { out, unavailable } = read;
  const ranked = P.standings(out.people, "recent");
  const credited = out.people.filter((p) => p.lifetime > 0 || p.medals.length);
  const head = { schema_version: 1, week_of: day(out.thisWeek), window_weeks: out.window, page: `${SITE}/standings`, unavailable };
  let body;
  if (who === null) {
    const rest = credited.filter((p) => !ranked.includes(p)).sort((a, b) => b.lifetime - a.lifetime || b.medals.length - a.medals.length);
    const latest = credited.flatMap((p) => p.medals.filter((m) => m.what).map((m) => ({ p, m }))).sort((a, b) => b.m.when - a.m.when).slice(0, 10);
    body = { ...head,
      how: "Each challenge site mints 1,000 points a week, split among its open boards and paid to that week's verified work; places rank the last 13 weeks.",
      totals: out.totals, crowns: out.crowns.filter((c) => c.who).map(crownJson),
      // Boards whose next step has points waiting, most first, as the page's line under the crowns says.
      waiting: out.boards.filter((b) => b.closed === null && b.waiting >= 1).sort((a, b) => b.waiting - a.waiting)
        .map((b) => ({ board: b.name, points: Math.round(b.waiting) })),
      latest: latest.map(({ p, m }) => ({ who: p.name, ...medalJson(m) })),
      people: [...ranked, ...rest].map((p) => personJson(P, p)) };
  } else {
    const p = credited.find((x) => x.name.toLowerCase() === who.toLowerCase());
    if (!p) return failure("PERSON_NOT_FOUND", 404);
    const medals = [...p.medals].sort((a, b) => MEDAL_ORDER[a.level] - MEDAL_ORDER[b.level] || b.when - a.when);
    body = { ...head, ...personJson(P, p), crowns: p.crowns.map(crownJson), awards: p.awards.map((a) => ({ title: a.title, date: a.date, url: a.url })),
      medals: medals.map(medalJson), your_work: p.login ? `${SITE}/you?login=${encodeURIComponent(p.login)}` : null };
  }
  return new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=60", "X-Content-Type-Options": "nosniff" } });
}

// The weeks as RSS (GET /api/checks/weekly.xml): each finished week's records, medals, first
// credits and most points (points.js weekly, as /updates shows them), linked to its block on
// /updates. A week joins the feed when it ends, so a feed reader, or a bot that posts a feed to a
// Telegram channel, gets one recap a week.
const xml = (text) => String(text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]);
const plural = (n, one, many) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
const list = (parts) => (parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts.join(""));
const clip = (text, n) => (text.length > n ? `${text.slice(0, n - 1).trimEnd()}…` : text);
const some = (names, n) => (names.length > n ? `${names.slice(0, n).join(", ")} and ${names.length - n} more` : names.join(", "));
function weekItem(P, w) {
  const iso = new Date(w.start).toISOString().slice(0, 10), label = new Date(w.start).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const name = (p) => P.displayName(p);
  const head = [w.records.length && plural(w.records.length, "record", "records"), w.medals && plural(w.medals, "medal", "medals"),
    w.newcomers.length && plural(w.newcomers.length, "new person", "new people")].filter(Boolean);
  const said = [
    [w.records.length && plural(w.records.length, "record", "records"), w.breaks.length && plural(w.breaks.length, "catch", "catches"), w.rows && `${plural(w.rows, "starks row", "starks rows")} paid`].filter(Boolean),
    w.medals ? [`${plural(w.medals, "medal", "medals")}, one every ${P.cadence(w.every)}`] : [],
    [`${plural(w.people.length, "person", "people")} credited${w.newcomers.length ? `, ${w.newcomers.length} for the first time: ${some(w.newcomers.map(name), 12)}` : ""}`],
    w.people.length ? [`Most points: ${w.people.slice(0, 3).map(([p, pts]) => `${name(p)} ${Math.round(pts).toLocaleString("en-US")}`).join(", ")}`] : [],
    w.records.length ? [`Records: ${w.records.slice(-5).reverse().map((x) => `${x.board.name}, ${clip(x.ref.title, 90)} (${name(x.who)})`).join("; ")}`
      + (w.records.length > 5 ? `; ${w.records.length - 5} more on /updates` : "")] : [],
  ].filter((part) => part.length).map((part) => `${list(part)}.`).join(" ");
  return `<item><title>${xml(`Week of ${label}${head.length ? `: ${head.join(", ")}` : ""}`)}</title><link>${SITE}/updates#week-${iso}</link>`
    + `<guid isPermaLink="false">provably.fast/weekly/${iso}</guid><pubDate>${new Date(w.start + P.WEEK).toUTCString()}</pubDate><description>${xml(said)}</description></item>`;
}
async function weeklyRoute(request, env, ctx) {
  const head = request.method === "HEAD";
  const reply = (response) => (head ? new Response(null, { status: response.status, headers: response.headers }) : response);
  if (new URL(request.url).search) return reply(failure("REQUEST_INVALID", 400));
  const read = await standingsOut(env, ctx);
  if (!read) return reply(failure("PLATFORM_UNAVAILABLE", 502));
  const P = globalThis.PfPoints, weeks = P.weekly(read.out).filter((w) => w.done).slice(0, 12);
  const body = `<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>provably.fast, week by week</title>`
    + `<link>${SITE}/updates</link><atom:link href="${SITE}/api/checks/weekly.xml" rel="self" type="application/rss+xml"/>`
    + `<description>Each week's verified work on every provably.fast challenge: records, medals and everyone credited, once the week ends.</description>`
    + `<language>en</language>${weeks.map((w) => weekItem(P, w)).join("")}</channel></rss>`;
  return new Response(head ? null : body, { headers: { "Content-Type": "application/rss+xml; charset=utf-8", "Cache-Control": "public, max-age=600", "X-Content-Type-Options": "nosniff" } });
}

// A person's share card (card.js): their stars in the night sky, their name, medals, crowns and
// place. ?v= is only there so a new medal or crown gives the picture a new address, which a link
// preview fetches again; it is kept an hour in this colo's cache.
const CARD = /^\/api\/checks\/card\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\.png$/;
async function cardRoute(request, env, ctx) {
  const url = new URL(request.url), name = url.pathname.match(CARD)[1];
  if ([...url.searchParams.keys()].some((key) => key !== "v") || !/^[0-9.]{0,24}$/.test(url.searchParams.get("v") || "")) return failure("REQUEST_INVALID", 400);
  const cache = typeof caches === "object" && caches.default ? caches.default : null;
  const kept = cache ? await cache.match(request.url) : null;
  if (kept) return kept;
  const read = await standingsOut(env, ctx);
  if (!read) return failure("PLATFORM_UNAVAILABLE", 502);
  const P = globalThis.PfPoints, { out } = read;
  const p = out.people.find((x) => x.name.toLowerCase() === name.toLowerCase() && (x.lifetime > 0 || x.medals.length));
  if (!p) return failure("PERSON_NOT_FOUND", 404);
  const place = P.standings(out.people, "recent").indexOf(p), sites = { starks: 0, postquantum: 0, stwo: 0, quantum: 0 };
  for (const m of p.medals) if (m.site in sites) sites[m.site] += 1;
  const png = await personCard({ name: P.displayName(p), who: p.name, medals: p.medals.length, crowns: p.crowns.length, place: place >= 0 ? place + 1 : null, sites,
    all: out.people.flatMap((x) => x.medals.map((m) => ({ ...m, who: x.name }))), now: Date.now() });
  const response = new Response(png, { headers: { "Content-Type": "image/png", "Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff" } });
  if (cache && ctx) ctx.waitUntil(cache.put(request.url, response.clone()));
  return response;
}

// Link previews for provably.fast/you?login=: a link to someone's work shared on X, LinkedIn,
// Telegram or Slack shows their own card (their stars, name and what they hold), where it showed
// the hub's. Only link-preview robots get the rewritten page; people get the page as Pages serves it,
// which draws itself, so a slow board never holds a person's page up. Anything else on this route,
// or anything that fails, is the page untouched.
const PREVIEW_ROBOTS = /Twitterbot|facebookexternalhit|LinkedInBot|TelegramBot|Slackbot|Discordbot|WhatsApp|redditbot|Embedly|Iframely|Mastodon|Bluesky|SkypeUriPreview|Applebot/i;
const escapeHtml = (text) => text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

async function youPage(request, env, ctx) {
  const page = await fetch(request);
  const url = new URL(request.url);
  const who = url.searchParams.get("login");
  if (request.method !== "GET" || !["/you", "/you.html"].includes(url.pathname) || !page.ok || !who || !LOGIN.test(who)
      || !PREVIEW_ROBOTS.test(request.headers.get("User-Agent") || "") || !/text\/html/.test(page.headers.get("Content-Type") || "")) {
    return page;
  }
  const html = await page.text();
  const headers = new Headers(page.headers);
  headers.delete("Content-Length"); headers.delete("ETag");
  let body = html;
  try {
    const P = globalThis.PfPoints;
    const read = await standingsOut(env, ctx);
    const p = read && read.out.people.find((x) => x.name.toLowerCase() === who.toLowerCase() && (x.lifetime > 0 || x.medals.length));
    if (p) {
      const name = escapeHtml(P.displayName(p));
      const title = `${name} on provably.fast`;
      const said = escapeHtml(`${P.inWords(p)}. Checked and credited by name.`);
      const here = `${SITE}/you?login=${encodeURIComponent(p.name)}`;
      const image = `${SITE}/api/checks/card/${encodeURIComponent(p.name)}.png?v=${p.medals.length}.${p.crowns.length}`;
      body = html
        .replace(/<title>[^<]*<\/title>/, `<title>${name} · provably.fast</title>`)
        .replace(/<meta name="description" content="[^"]*">/, `<meta name="description" content="${said}">`)
        .replace(/<meta property="og:url" content="[^"]*">/, `<meta property="og:url" content="${here}">`)
        .replace(/<meta property="og:title" content="[^"]*">/, `<meta property="og:title" content="${title}">`)
        .replace(/<meta property="og:description" content="[^"]*">/, `<meta property="og:description" content="${said}">`)
        .replace(/<link rel="canonical" href="[^"]*">/, `<link rel="canonical" href="${here}">`);
      body = body.replace(/<meta property="og:image" content="[^"]*">/,
        `<meta property="og:image" content="${image}">\n    <meta property="og:image:width" content="1200">\n    <meta property="og:image:height" content="630">`
        + `\n    <meta property="og:image:alt" content="${name}'s stars on provably.fast: ${said}">\n    <meta name="twitter:card" content="summary_large_image">`);
    }
  } catch { body = html; }
  return new Response(body, { status: page.status, headers });
}

export async function handleRequest(request, env, wasm, ctx) {
  const { pathname } = new URL(request.url);
  // The /you route belongs to the page, so it never answers with this Worker's own errors.
  if (pathname.startsWith("/you")) {
    try { return await youPage(request, env, ctx); } catch { return fetch(request); }
  }
  const finish = (response) => (request.method === "HEAD"
    ? new Response(null, { status: response.status, headers: response.headers })
    : response);
  try {
    if (request.method === "GET" && pathname === "/api/checks/key") {
      const own = typeof env.CHECKS_PUBLIC_KEY === "string";
      return json({ schema_version: 1, key: own ? env.CHECKS_KEY_ID : SIGNING_KEY.id, algorithm: "Ed25519",
        public_key: own ? env.CHECKS_PUBLIC_KEY : SIGNING_KEY.publicKey,
        limits: { cpu_ms: 10_000, source_bytes: LIMITS.sourceBytes,
          inline_input_bytes: INLINE_BYTES, result_bytes: LIMITS.outputBytes, stdout_bytes: LIMITS.stdoutBytes,
          steps: LIMITS.steps, heap_bytes: LIMITS.heapBytes } });
    }
    if (request.method === "POST" && pathname === "/api/checks/try") return await runTrial(request, env, wasm);
    if (request.method === "POST" && pathname === "/api/checks/commitments") return await commit(request, env);
    if (request.method === "GET" && pathname === "/api/checks/ledger-head") return await ledgerHead(request, env);
    if (request.method === "GET" && pathname === "/api/checks/receipt") return await receipt(request, env);
    if (request.method === "GET" && pathname === "/api/checks/standings") return await standingsRoute(request, env, ctx);
    if (request.method === "GET" && pathname === "/api/checks/sources") return await sourcesRoute(request, env, ctx);
    if (request.method === "GET" && pathname === "/api/checks/front") return await frontRoute(request, env, ctx);
    if (request.method === "GET" && CARD.test(pathname)) return await cardRoute(request, env, ctx);
    if ((request.method === "GET" || request.method === "HEAD") && pathname === "/api/checks/weekly.xml") return finish(await weeklyRoute(request, env, ctx));
    const match = pathname.match(PROGRAM_RUNS);
    if (request.method === "POST" && match) return await runPublished(request, env, wasm, match[1]);
    return finish(failure("NOT_FOUND", 404));
  } catch {
    return finish(failure("CHECKS_UNAVAILABLE", 503));
  }
}
