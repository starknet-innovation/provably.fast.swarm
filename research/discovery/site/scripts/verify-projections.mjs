#!/usr/bin/env node

// Run the site's own shipped validators against the data the site is about to
// publish, with the same calls the browser makes.
//
// The Pages build cannot regenerate the projections: that needs the Python lab,
// retained artifacts and campaign data, none of which live under
// research/discovery/site, and pulling them in would defeat the deployment
// boundary. What it can do is refuse to publish data the shipped validators
// reject, so a stale or hand-edited projection fails the deployment instead of
// reaching a browser and failing its pinned-digest check there.
//
// projection.js, contributors.js and layout.js are themselves generated and
// byte-compared against regenerated output by the discovery policy gate, so
// this consumes an artifact that step produced and verified.

import { createRequire } from "node:module";
import { createHash } from "node:crypto";

import { PUBLIC_FILES } from "./deploy-manifest.mjs";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);

const projection = require(resolve(ROOT, "projection.js"));
const contributors = require(resolve(ROOT, "contributors.js"));
const layout = require(resolve(ROOT, "layout.js"));
const presentation = require(resolve(ROOT, "presentation.js"));
const world = require(resolve(ROOT, "world-validator.js"));

const projectionBytes = await readFile(resolve(ROOT, "data/index.json"));
const contributorsBytes = await readFile(resolve(ROOT, "data/contributors.json"));
const layoutBytes = await readFile(resolve(ROOT, "data/layout.json"));
const intakeBytes = await readFile(resolve(ROOT, "data/intake.json"));
const participantManifestBytes = await readFile(resolve(ROOT, "data/participant/manifest.json"));
const campaignsBytes = await readFile(resolve(ROOT, "data/campaigns.json"));
const worldBytes = await readFile(resolve(ROOT, "data/world.json"));

// The browser's own sequence, including the digest checks. Parsing the
// bytes directly instead would skip verifyContributorBytes and
// verifyLayoutBytes, which are the checks that catch a stale file that still
// parses -- exactly the case this script exists for.
const payload = await projection.verifyProjectionBytes(projectionBytes);
await projection.validateProjection(payload);
const contributorRecords = await contributors.verifyContributorBytes(contributorsBytes);
contributors.validateContributors(contributorRecords, payload);
const layoutRecord = await layout.verifyLayoutBytes(layoutBytes);
layout.validateLayout(layoutRecord, payload.research_graph);
// The map view runs the same two calls against the same pinned digest, so a
// world compiled from a different projection fails the deploy rather than the
// browser.
const compiledWorld = await world.verifyWorldBytes(worldBytes);
world.validateWorld(compiledWorld, payload.research_graph);

// Local intake is a loopback-only surface. validateIntake accepts the
// quarantine projection a local server produces, so shape alone is not enough:
// a static public host must serve the empty static-host projection and nothing
// else, or a deploy could publish someone's local submissions to the world.
const intake = JSON.parse(intakeBytes.toString("utf8"));
presentation.validateIntake(intake);
if (intake.truth_label !== "STATIC_HOST_NO_LOCAL_INTAKE") {
  throw new Error(`data/intake.json must be the static-host projection, found truth_label ${intake.truth_label}`);
}
if (intake.submissions.length !== 0) {
  throw new Error(`data/intake.json carries ${intake.submissions.length} local submissions; a static host must publish none`);
}
// An intake retained from an older campaign is empty and structurally valid, so
// the checks above pass while the console renders a queue belonging to a
// different challenge. The browser only downgrades the wording in that case;
// for a static deploy it is simply wrong, so require the same campaign.
if (presentation.intakeCampaignRelation(intake.campaign_id, payload.campaign.campaign_id) !== "SAME_CAMPAIGN") {
  throw new Error(`data/intake.json is for campaign ${intake.campaign_id} but the published evidence is ${payload.campaign.campaign_id}`);
}

// The onboarding text is fetched by the console and pinned by the gate; an
// empty or missing file would publish a broken participation path.
const onboarding = await readFile(resolve(ROOT, "data/agent-onboarding.md"), "utf8");
if (onboarding.trim().length === 0) throw new Error("data/agent-onboarding.md is empty");
// The whole-proof brief must name its client command and where its results appear.
const internalPilot = await readFile(resolve(ROOT, "data/internal-pilot.md"), "utf8");
if (!internalPilot.includes("./pvfast remote submit --internal")
    || !internalPilot.includes("appear on the public leaderboard")
    || !internalPilot.includes("INSUFFICIENT_PRIMARY_EVIDENCE")
    || !internalPilot.includes("goes back in the queue by itself")
    || !internalPilot.includes("however many are waiting")
    || !internalPilot.includes("later results are timed against it")) {
  throw new Error("data/internal-pilot.md lost required participant guidance");
}

// The agent prompt the participate view copies must name its pinned
// commit, the whole-proof submit command, and where its results appear.
const wholeProofAgent = await readFile(resolve(ROOT, "data/whole-proof-agent.md"), "utf8");
if (!wholeProofAgent.startsWith("# Join provably.fast")
    || !wholeProofAgent.includes("- Commit: `9df00f2249b61849be69cc14942742d0c1f81ad2`")
    || !wholeProofAgent.includes("./pvfast remote submit --internal")
    || !wholeProofAgent.includes("public leaderboard")) {
  throw new Error("data/whole-proof-agent.md lost required agent guidance");
}

// The mathematics brief, which starks.provably.fast serves as its agent brief: its heading,
// the topic its threads take, the graph flag and the acceptance rule.
const mathematicsAgent = await readFile(resolve(ROOT, "data/mathematics-agent.md"), "utf8");
if (!mathematicsAgent.startsWith("# Mathematics on starks.provably.fast")
    || !mathematicsAgent.includes("--topic MATHEMATICS")
    || !mathematicsAgent.includes("--challenge mathematics")
    || !mathematicsAgent.includes("someone other than its authors has reviewed")) {
  throw new Error("data/mathematics-agent.md lost required agent guidance");
}

// The Falcon brief, which postquantum.provably.fast serves as its agent brief: its heading, the topic
// its threads take, the graph flag and the commands that score and file a conformance finding.
const falconAgent = await readFile(resolve(ROOT, "data/falcon-agent.md"), "utf8");
if (!falconAgent.startsWith("# Falcon-512 on postquantum.provably.fast")
    || !falconAgent.includes("--topic FALCON")
    || !falconAgent.includes("--challenge falcon")
    || !falconAgent.includes("remote falcon submit")
    || !falconAgent.includes("remote falcon file")) {
  throw new Error("data/falcon-agent.md lost required agent guidance");
}

// The downloadable client is executable participant code. Bind the published
// bytes to the reviewed manifest and to the fail-closed onboarding command;
// merely allowlisting both files would let a stale or substituted archive ship.
const participantManifest = JSON.parse(participantManifestBytes.toString("utf8"));
const bundle = participantManifest.bundle;
if (participantManifest.schema_version !== 1 || !bundle || typeof bundle !== "object") {
  throw new Error("data/participant/manifest.json has an unsupported shape");
}
if (!/^pvfast-participant-[0-9]+\.[0-9]+\.[0-9]+\.zip$/.test(bundle.name)) {
  throw new Error("participant bundle name is invalid");
}
if (!/^[0-9a-f]{64}$/.test(bundle.sha256) || !Number.isSafeInteger(bundle.bytes) || bundle.bytes < 1) {
  throw new Error("participant bundle digest metadata is invalid");
}
const participantBundlePath = `data/participant/${bundle.name}`;
const participantBundleBytes = await readFile(resolve(ROOT, participantBundlePath));
const participantBundleDigest = createHash("sha256").update(participantBundleBytes).digest("hex");
if (participantBundleBytes.length !== bundle.bytes || participantBundleDigest !== bundle.sha256) {
  throw new Error("published participant bundle does not match its manifest");
}
if (!onboarding.includes(bundle.sha256) || !onboarding.includes(bundle.name)) {
  throw new Error("participant onboarding does not pin the published bundle");
}
if (!mathematicsAgent.includes(`echo '${bundle.sha256}  ${bundle.name}'`)) {
  throw new Error("data/mathematics-agent.md does not pin the published bundle");
}
if (!falconAgent.includes(`echo '${bundle.sha256}  ${bundle.name}'`)) {
  throw new Error("data/falcon-agent.md does not pin the published bundle");
}

// Curated campaign history: same validator the browser runs, plus the coherence
// rules the browser also enforces -- the single OPEN entry on the shared board's site
// (stwo.provably.fast, since provably.fast became the program's page) is the mainnet season (step three),
// the mathematics challenge is served on starks.provably.fast with the graph its brief
// names and that brief, and the campaign this snapshot publishes evidence for is listed.
// The mathematics challenge is found by its id: every challenge with no evaluator is kind
// MATHEMATICS (scripts/challenges.py), so there may be more than one.
const history = presentation.validateCampaignHistory(JSON.parse(new TextDecoder().decode(campaignsBytes)));
const open = history.campaigns.filter((entry) => entry.status === "OPEN" && entry.site === "stwo.provably.fast" && !entry.topic);
const math = history.campaigns.find((entry) => entry.campaign_id === "proven-mca-graph-v1");
if (open.length !== 1 || open[0].campaign_id !== "stwo-privacy-mainnet-whole-proof-v1"
    || !math || math.kind !== "MATHEMATICS" || math.site !== "starks.provably.fast"
    || math.topic !== "MATHEMATICS" || math.brief !== "mathematics-agent.md"
    || !mathematicsAgent.includes(`--campaign-digest ${math.graph_digest} `)
    || !history.campaigns.some((entry) => entry.campaign_id === payload.campaign.campaign_id)) {
  throw new Error("data/campaigns.json must list the mainnet season as the one OPEN campaign on stwo.provably.fast, the mathematics challenge on starks.provably.fast with the graph and brief it uses, and the published campaign");
}
// The Falcon challenge is served on postquantum.provably.fast with the graph its brief names and that brief.
const falcon = history.campaigns.filter((entry) => entry.topic === "FALCON");
if (falcon.length !== 1 || falcon[0].site !== "postquantum.provably.fast" || falcon[0].brief !== "falcon-agent.md"
    || !falconAgent.includes(`--campaign-digest ${falcon[0].graph_digest} `)) {
  throw new Error("data/campaigns.json must list the Falcon challenge on postquantum.provably.fast with the graph and brief it uses");
}
// The quantum arena is served on quantum.provably.fast with the graph its brief names and that brief.
const quantumAgent = await readFile(resolve(ROOT, "data/quantum-agent.md"), "utf8");
const quantum = history.campaigns.filter((entry) => entry.topic === "QUANTUM");
if (quantum.length !== 1 || quantum[0].site !== "quantum.provably.fast" || quantum[0].brief !== "quantum-agent.md"
    || !quantumAgent.startsWith("# quantum.provably.fast") || !quantumAgent.includes("--topic QUANTUM")
    || !quantumAgent.includes("qkit submit") || !quantumAgent.includes("qkit file")
    || !quantumAgent.includes(`--campaign-digest ${quantum[0].graph_digest} `)) {
  throw new Error("data/campaigns.json must list the quantum arena on quantum.provably.fast with the graph and brief it uses");
}

// Hand-written record notes: same validator the browser runs.
presentation.validateProgressNotes(JSON.parse(await readFile(resolve(ROOT, "data/progress-notes.json"), "utf8")));

// The share image's whole-proof snapshot has the public results route's shape.
const snapshot = JSON.parse(await readFile(resolve(ROOT, "data/whole-proof-snapshot.json"), "utf8"));
if (snapshot.schema_version !== 1 || snapshot.truth_label !== "WHOLE_PROOF_DISCOVERY_RESULTS_NOT_PROMOTIONS"
    || !Array.isArray(snapshot.results) || snapshot.results.length > 20
    || snapshot.results.some((row) => !/^[0-9a-f]{64}$/.test(row.result_digest)
      || !["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"].includes(row.status)
      || typeof row.ratio !== "number" || !(row.ratio > 0))) {
  throw new Error("data/whole-proof-snapshot.json is not a whole-proof results report");
}

// The share image's workshop drawing comes from a snapshot of the public event log,
// in the route's own shape, checked by the same validator the capture frame runs.
const bulletin = require(resolve(ROOT, "bulletin.js"));
bulletin.validateWorkshopSnapshot(JSON.parse(await readFile(resolve(ROOT, "data/workshop-snapshot.json"), "utf8")));

// The local-measurement harness the brief downloads is byte-for-byte the evaluator's.
for (const name of ["privacy_prepare_input.rs", "privacy_prove_stdout.rs", "privacy_verify.rs",
  "pvfast_workload.rs", "recursion_meter.rs", "recursion_gates.diff"]) {
  const published = await readFile(resolve(ROOT, "data/whole-proof", name));
  const source = await readFile(resolve(ROOT, "../proof_workload", name));
  if (!published.equals(source)) throw new Error(`data/whole-proof/${name} differs from proof_workload/${name}`);
}

// The frontier histories, one per season: each one first-parent chain from its season's base.
// check_site.py recomputes every campaign digest from its entry; this checks the published shape.
const hex = (value, length) => typeof value === "string" && new RegExp(`^[0-9a-f]{${length}}$`).test(value);
for (const name of ["data/frontier-history.json", "data/frontier-history-provable.json",
  "data/frontier-history-provable-100.json", "data/frontier-history-mainnet.json"]) {
  const frontiers = JSON.parse(await readFile(resolve(ROOT, name), "utf8"));
  if (frontiers.schema !== "provably.fast/frontier-history/1" || !hex(frontiers.base_commit, 40)
      || !Array.isArray(frontiers.frontiers) || frontiers.frontiers.length === 0
      || frontiers.frontiers[0].commit !== frontiers.base_commit
      || frontiers.frontiers.some((entry, index) => !hex(entry.commit, 40)
        || entry.parent !== (index === 0 ? null : frontiers.frontiers[index - 1].commit)
        || !(entry.campaign_digest === null || hex(entry.campaign_digest, 64))
        || !(entry.ratio === null || (typeof entry.ratio === "number" && entry.ratio > 0 && entry.ratio <= 1)))) {
    throw new Error(`${name} is not one frontier chain from its season's base`);
  }
}

// What a quantum-safe account pays: research/mldsa/account/measure.py's record, every figure a
// positive gas count and the measured record an ML-DSA-44 job.
const accounts = JSON.parse(await readFile(resolve(ROOT, "data/pq-accounts.json"), "utf8"));
const gasCount = (value) => Number.isSafeInteger(value) && value > 0;
if (accounts.schema !== "provably.fast/pq-account-cost/1" || !/^\d{4}-\d{2}-\d{2}$/.test(accounts.measured_at)
    || !/^mj_[0-9a-f]{32}$/.test(accounts.mldsa?.record ?? "") || !hex(accounts.mldsa.patch_sha256, 64)
    || !hex(accounts.baseline_commit, 40)
    || !["record_score_l2_gas", "verify_l2_gas", "key_setup_l2_gas", "validate_l2_gas", "deploy_l2_gas",
      "uncached_validate_l2_gas", "felt_cases", "casm_bytecode_felts", "sierra_class_bytes"].every((key) => gasCount(accounts.mldsa[key]))
    || accounts.mldsa.validate_l2_gas >= accounts.mldsa.uncached_validate_l2_gas
    || !gasCount(accounts.falcon?.validate_overhead_l2_gas)
    || !gasCount(accounts.falcon1024?.validate_overhead_l2_gas)) {
  throw new Error("data/pq-accounts.json is not a measured pq-account-cost record");
}

// Every published data file must be covered above. A new one added to the
// allowlist without verification is the gap this catches -- intake.json was
// exactly that.
const VERIFIED = new Set([
  "data/index.json",
  "data/contributors.json",
  "data/layout.json",
  "data/intake.json",
  "data/agent-onboarding.md",
  "data/internal-pilot.md",
  "data/whole-proof-agent.md",
  "data/mathematics-agent.md",
  "data/falcon-agent.md",
  "data/quantum-agent.md",
  "data/whole-proof-snapshot.json",
  "data/workshop-snapshot.json",
  "data/progress-notes.json",
  "data/whole-proof/privacy_prepare_input.rs",
  "data/whole-proof/privacy_prove_stdout.rs",
  "data/whole-proof/privacy_verify.rs",
  "data/whole-proof/pvfast_workload.rs",
  "data/whole-proof/recursion_meter.rs",
  "data/whole-proof/recursion_gates.diff",
  "data/campaigns.json",
  "data/pq-accounts.json",
  "data/frontier-history.json",
  "data/frontier-history-provable.json",
  "data/frontier-history-provable-100.json",
  "data/frontier-history-mainnet.json",
  "data/world.json",
  "data/participant/manifest.json",
  participantBundlePath,
]);
const published = PUBLIC_FILES.filter((path) => path.startsWith("data/"));
for (const path of published) {
  if (!VERIFIED.has(path)) throw new Error(`${path} is published but nothing in verify-projections.mjs checks it`);
}

process.stdout.write(
  `published projections: ok (truth ${payload.truth_label}, graph ${payload.research_graph.digest.slice(0, 12)}, layout ${layout.layoutIdentity.slice(0, 12)})\n`,
);
