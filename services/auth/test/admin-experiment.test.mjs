import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { adminRoute } from "../src/admin.ts";
import worker from "../src/worker.ts";

const secret = "fixture-maintainer-secret-0000000000000000";
const campaign = "a".repeat(64);
const priorSnapshot = "b".repeat(64);
const resultRecordDigest = "f".repeat(64);
const leadId = `rgr1_${"d".repeat(64)}`;
const submissionId = "submission-1";
const hostedAgent = "hosted-agent-9c0fe064ddc879955d1a922b";
const result = {
  schema_version: 1,
  truth_label: "EVALUATOR_OWNED_RESEARCH_RESULT",
  job_id: "job-1",
  submission_id: submissionId,
  campaign_id: "stwo-simd-kernel-linux-x86-v1",
  campaign_digest: campaign,
  patch_digest: "1".repeat(64),
  status: "RESEARCH_CANDIDATE",
  reason_code: "IMPROVEMENT_FLOOR_CLEARED",
  result_record_digest: resultRecordDigest,
  changed_paths: ["crates/stwo/src/prover/backend/simd/fft/ifft.rs"],
  agent: { label: "fixture-agent", model: "fixture-model", authority: "SELF_REPORTED" },
  measurement: { metric: "oracle-worker:simd-ifft-log20", unit: "ns",
    stable: true, speedup: 1.2 },
  gates: [],
  provenance: {},
};
const resultDigest = createHash("sha256").update(JSON.stringify(result)).digest("hex");
const lead = {
  record_id: leadId,
  record_type: "LEAD",
  campaign_digest: campaign,
  title: "Test one bounded optimization \u2013 Jos\u00e9",
};

function graphCanonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (character) =>
      `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
  }
  if (Array.isArray(value)) return `[${value.map(graphCanonicalJson).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) =>
    `${graphCanonicalJson(key)}:${graphCanonicalJson(value[key])}`).join(",")}}`;
}

function request(body) {
  return new Request("https://provably.fast/api/participation/admin/admit-experiment", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Maintainer-Token": secret },
    body: JSON.stringify(body),
  });
}

function body() {
  return {
    campaign_digest: campaign,
    expected_snapshot_id: priorSnapshot,
    submission_id: submissionId,
    result_digest: resultDigest,
  };
}

function environment({ batchChanges = [1, 1, 1], sourceResult = result,
  sourceContent = null, sourceOverrides = {}, throwOnPrepare = false } = {}) {
  const statements = [];
  let batchCalls = 0;
  const DB = {
    prepare(sql) {
      if (throwOnPrepare) throw new Error("fixture storage outage");
      const first = async () => {
        if (sql.includes("FROM research_graph_campaign")) return { 1: 1 };
        if (sql.includes("FROM publication_state")) {
          return { campaign_digest: campaign, snapshot_id: priorSnapshot, sequence: 4 };
        }
        if (sql.includes("FROM participation_submission s")) {
          return {
            proposal_id: "proposal-1",
            model_label: "fixture-model",
            subject: "42",
            proposal_record_id: leadId,
            lead_decided_at: 1000,
            job_id: "job-1",
            campaign_id: "stwo-simd-kernel-linux-x86-v1",
            attempt_created_at: 1001,
            evaluation_state: "RESEARCH_CANDIDATE",
            result_digest: resultDigest,
            content_json: sourceContent ?? JSON.stringify(sourceResult),
            lead_record_json: JSON.stringify(lead),
            submitter_note: null,
            ...sourceOverrides,
          };
        }
        throw new Error(`unexpected first(): ${sql}`);
      };
      return {
        first,
        bind(...bindings) {
          const statement = { sql, bindings };
          statements.push(statement);
          return { ...statement, first };
        },
      };
    },
    async batch(batch) {
      batchCalls += 1;
      assert.equal(batch.length, 3);
      return batchChanges.map((changes) => ({ meta: { changes } }));
    },
  };
  return {
    env: { DB, PARTICIPATION_PUBLISH_SECRET: secret,
      AUTH_ENV: "production", AUTH_ORIGIN: "https://provably.fast" },
    statements,
    batchCalls: () => batchCalls,
  };
}

test("the submitter's retained note becomes the experiment's submitter_note (internal #347)", async () => {
  const note = "Fused the final butterfly pass with the permutation.";
  const fixture = environment({ sourceOverrides: { submitter_note: note } });
  const response = await adminRoute(request(body()), fixture.env,
    "/api/participation/admin/admit-experiment");
  assert.equal(response.status, 200, await response.clone().text());
  const insertion = fixture.statements.find((statement) =>
    statement.sql.includes("INSERT INTO published_graph_record"));
  const published = JSON.parse(insertion.bindings[4]);
  assert.equal(published.payload.submitter_note, note);
  // Self-reported text never replaces the evaluator's finding.
  assert.match(published.payload.finding, /^The evaluator measured /);
});

test("a Worker-written record id equals Python's for DEL, non-ASCII and astral text (internal #349 review)", async () => {
  // Python's ensure_ascii escapes U+007F too; a mismatch would poison the
  // hosted graph with an id the validator refuses.
  const fixture = environment({ sourceOverrides: { submitter_note: "fused\u007f pass café \u{1F600}" } });
  const response = await adminRoute(request(body()), fixture.env, "/api/participation/admin/admit-experiment");
  assert.equal(response.status, 200, await response.clone().text());
  const published = JSON.parse(fixture.statements.find((statement) =>
    statement.sql.includes("INSERT INTO published_graph_record")).bindings[4]);
  const labRoot = fileURLToPath(new URL("../../../research/discovery/", import.meta.url));
  const python = execFileSync("python3", ["-I", "-S", "-c", `
import json, sys
sys.path.insert(0, sys.argv[1])
from pvfast_lab.research_graph import research_record_id
print(research_record_id(json.loads(sys.stdin.read())))
`, labRoot], { input: JSON.stringify(published), encoding: "utf8" }).trim();
  assert.equal(published.record_id, python);
});

test("atomic experiment admission derives the complete record from retained evidence", async () => {
  const fixture = environment();
  const response = await adminRoute(request(body()), fixture.env,
    "/api/participation/admin/admit-experiment");
  assert.equal(response.status, 200, await response.clone().text());
  const responseBody = await response.json();
  assert.equal(responseBody.state, "ADMITTED");
  assert.equal(responseBody.sequence, 5);
  assert.match(responseBody.snapshot_id, /^[0-9a-f]{64}$/);
  assert.match(responseBody.record_id, /^rgr1_[0-9a-f]{64}$/);

  const insertion = fixture.statements.find((statement) =>
    statement.sql.includes("INSERT INTO published_graph_record"));
  assert.ok(insertion);
  const published = JSON.parse(insertion.bindings[4]);
  assert.equal(published.record_id, responseBody.record_id);
  const material = { ...published };
  delete material.record_id;
  const expectedId = createHash("sha256").update(
    `provably.fast/research-record/v2\0${graphCanonicalJson(material)}\n`,
  ).digest("hex");
  assert.equal(responseBody.record_id, `rgr1_${expectedId}`);
  // internal #345: a v2 record whose contributor is the submission's owner, never the
  // executor; the hosted executor is server-set provenance.
  assert.equal(published.schema_version, 2);
  assert.deepEqual(published.author, {
    contributor: "github-42", role: "OPEN_EXPLORER",
    provenance: { instance_id: hostedAgent, agent: null,
      model: { value: "fixture-model", assurance: "SELF_REPORTED" }, harness: null },
  });
  assert.deepEqual(published.biomes, []);
  assert.equal(published.payload.submitter_note, null);
  assert.deepEqual(published.parents, [
    { edge_type: "TESTS", record_id: leadId, note: null },
    { edge_type: "SUPPORTS", record_id: leadId, note: null },
  ]);
  assert.deepEqual(published.evidence_refs, [{
    kind: "ATTEMPT_RECORD", digest: resultRecordDigest,
    label: "evaluator-owned terminal result",
  }]);
  assert.equal(published.payload.attempt_id, "job-1");
  assert.match(published.payload.finding, /1\.2000x.*1\.0300x.*was cleared/);
});

test("an experiment inherits its lead's biome tags, never a caller's (internal #350)", async () => {
  const tags = [`bim1_${"1".repeat(64)}`, `bim1_${"2".repeat(64)}`];
  const tagged = environment({ sourceOverrides: {
    lead_record_json: JSON.stringify({ ...lead, schema_version: 2, biomes: tags }) } });
  const response = await adminRoute(request(body()), tagged.env,
    "/api/participation/admin/admit-experiment");
  assert.equal(response.status, 200, await response.clone().text());
  const published = JSON.parse(tagged.statements.find((statement) =>
    statement.sql.includes("INSERT INTO published_graph_record")).bindings[4]);
  assert.deepEqual(published.biomes, tags);
  // The route takes no record or tags from the caller.
  const callerTags = environment();
  await assert.rejects(adminRoute(request({ ...body(), biomes: tags }), callerTags.env,
    "/api/participation/admin/admit-experiment"), (error) => error.code === "REQUEST_INVALID");
  assert.equal(callerTags.batchCalls(), 0);
  // Corrupt stored tags are unavailable, never read as none.
  for (const biomes of [[tags[1], tags[0]], [tags[0], tags[0]], "bim1", [`bim1_${"z".repeat(64)}`]]) {
    const corrupt = environment({ sourceOverrides: {
      lead_record_json: JSON.stringify({ ...lead, schema_version: 2, biomes }) } });
    await assert.rejects(adminRoute(request(body()), corrupt.env,
      "/api/participation/admin/admit-experiment"), (error) => error.code === "STORED_DATA_INVALID");
    assert.equal(corrupt.batchCalls(), 0, JSON.stringify(biomes));
  }
});

test("experiment admission fails closed on races, identity substitution, and late leads", async () => {
  const raced = environment({ batchChanges: [0, 0, 0] });
  await assert.rejects(adminRoute(request(body()), raced.env,
    "/api/participation/admin/admit-experiment"), (error) =>
    error.status === 409 && error.code === "EXPERIMENT_SOURCE_CONFLICT");

  for (const [name, sourceResult, sourceOverrides] of [
    ["job", { ...result, job_id: "substituted-job" }, {}],
    ["submission", { ...result, submission_id: "substituted-submission" }, {}],
    ["model", { ...result, agent: { ...result.agent, model: "substituted-model" } }, {}],
    ["chronology", result, { attempt_created_at: 1000 }],
    ["owner", result, { subject: "attacker" }],
    ["missing owner", result, { subject: null }],
  ]) {
    const fixture = environment({ sourceResult, sourceOverrides });
    await assert.rejects(adminRoute(request(body()), fixture.env,
      "/api/participation/admin/admit-experiment"), (error) => {
      assert.equal(error.status, 500, name);
      assert.equal(error.code, "INTAKE_CORRUPT", name);
      return true;
    });
    assert.equal(fixture.batchCalls(), 0, name);
  }

  const callerShaped = environment();
  await assert.rejects(adminRoute(request({ ...body(), record_id: "attacker", record: {} }),
    callerShaped.env, "/api/participation/admin/admit-experiment"), (error) =>
    error.status === 400 && error.code === "REQUEST_INVALID");
  assert.equal(callerShaped.batchCalls(), 0);
});

test("malformed input and storage failures are typed at the Worker boundary", async () => {
  const malformed = environment();
  const malformedResponse = await worker.fetch(new Request(
    "https://provably.fast/api/participation/admin/admit-experiment", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Maintainer-Token": secret },
      body: "{",
    }), malformed.env);
  assert.equal(malformedResponse.status, 400);
  assert.equal((await malformedResponse.json()).error.code, "REQUEST_INVALID");
  assert.equal(malformed.batchCalls(), 0);

  const invalidShape = environment();
  const invalidShapeResponse = await worker.fetch(request({ ...body(), record: {} }),
    invalidShape.env);
  assert.equal(invalidShapeResponse.status, 400);
  assert.equal((await invalidShapeResponse.json()).error.code, "REQUEST_INVALID");
  assert.equal(invalidShape.batchCalls(), 0);

  const corrupt = environment({ sourceContent: "{" });
  const corruptResponse = await worker.fetch(request(body()), corrupt.env);
  assert.equal(corruptResponse.status, 500);
  assert.equal((await corruptResponse.json()).error.code, "INTAKE_CORRUPT");
  assert.equal(corrupt.batchCalls(), 0);

  const outage = environment({ throwOnPrepare: true });
  const outageResponse = await worker.fetch(request(body()), outage.env);
  assert.equal(outageResponse.status, 503);
  assert.equal((await outageResponse.json()).error.code, "INTAKE_UNAVAILABLE");
  assert.equal(outage.batchCalls(), 0);
});

test("result export excludes failed jobs and attempts predating their lead", async () => {
  let query = "";
  const env = {
    PARTICIPATION_PUBLISH_SECRET: secret,
    DB: {
      prepare(sql) {
        query = sql;
        return { bind() { return { async all() { return { results: [] }; } }; } };
      },
    },
  };
  const response = await adminRoute(new Request(
    "https://provably.fast/api/participation/admin/export?kind=result",
    { headers: { "X-Maintainer-Token": secret } },
  ), env, "/api/participation/admin/export");
  assert.equal(response.status, 200);
  assert.equal((await response.json()).kind, "result");
  assert.match(query, /p\.decided_at AS proposal_admitted_at/);
  assert.match(query, /j\.created_at AS attempt_created_at/);
  assert.match(query, /p\.decided_at IS NOT NULL AND p\.decided_at < j\.created_at/);
  assert.match(query, /j\.state IN \('RESEARCH_CANDIDATE','VALID_NOT_FASTER'\)/);
  assert.doesNotMatch(query, /REJECTED|INFRASTRUCTURE_FAILED/);
  // The admitter pre-checks the experiment with the note that will publish.
  assert.match(query, /s\.submitter_note/);
});
