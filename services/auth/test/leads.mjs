// Test helper (internal #347): every new submission tests an admitted, published LEAD.
// Writes the admitted proposal and its published record straight to D1, so a
// test that is about something else needs no graph snapshot of its own.
import { createHash, randomUUID } from "node:crypto";

const sha256 = (value) => createHash("sha256").update(value).digest("hex");

export async function admittedLead(db, grant, campaign, { recordType = "LEAD", decidedAt = Date.now() - 60_000 } = {}) {
  const id = await proposedLead(db, grant, campaign, { recordType, createdAt: decidedAt });
  await admitLead(db, id, decidedAt);
  return id;
}

// A proposal the admitter has not decided yet: PROPOSED, with no published record.
export async function proposedLead(db, grant, campaign, { recordType = "LEAD", createdAt = Date.now() - 60_000 } = {}) {
  const id = `lead-${randomUUID()}`;
  await registerGraphCampaign(db, campaign);
  // The proposal snapshot guard: EMPTY only while this campaign has published nothing.
  const state = await db.prepare("SELECT snapshot_id FROM publication_state WHERE campaign_digest = ?")
    .bind(campaign).first();
  await db.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, "
    + "snapshot_id, idempotency_key, body_digest, body, state, created_at) "
    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?)",
  ).bind(id, grant.userId, grant.subject, grant.grantId, grant.clientId, campaign, state?.snapshot_id ?? "EMPTY",
    id, "0".repeat(64),
    JSON.stringify({ kind: recordType, parents: [], payload: { original: true } }), createdAt).run();
  return id;
}

// Admits a proposal and publishes its record, as admit-lead does in one batch.
export async function admitLead(db, id, decidedAt = Date.now() - 60_000) {
  const recordId = `rgr1_${sha256(id)}`;
  const { campaign_digest: campaign, body } = await db.prepare(
    "SELECT campaign_digest, body FROM participation_proposal WHERE id = ?").bind(id).first();
  await db.prepare("UPDATE participation_proposal SET state = 'ADMITTED', record_id = ?, decided_at = ? WHERE id = ?")
    .bind(recordId, decidedAt, id).run();
  await db.prepare(
    "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at, source_kind, source_id) "
    // Far above any head a test publishes, so a later publication never
    // collides with it (AUTOINCREMENT placed it past every head before 0034).
    + "VALUES ((SELECT MAX(COALESCE(MAX(sequence), 0), 1000000) + 1 FROM published_graph_record WHERE campaign_digest = ?), "
    + "?, ?, ?, ?, 'proposal', ?)",
  ).bind(campaign, recordId, campaign, JSON.stringify({ record_id: recordId, record_type: JSON.parse(body).kind,
    title: "Fixture lead", campaign_digest: campaign }), decidedAt, id).run();
}

// Registers a campaign's research graph (migration 0034) the way an operator
// does, directly in D1. The first one registered is the default graph.
export async function registerGraphCampaign(db, campaign) {
  await db.prepare(
    "INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at) "
    + "SELECT ?, NOT EXISTS (SELECT 1 FROM research_graph_campaign WHERE is_default = 1), 0 "
    + "WHERE NOT EXISTS (SELECT 1 FROM research_graph_campaign WHERE campaign_digest = ?)",
  ).bind(campaign, campaign).run();
}

// Makes a campaign the default graph, as a fixture that seeds "the" graph did
// before graphs were keyed by campaign.
export async function defaultGraphCampaign(db, campaign) {
  await db.batch([
    db.prepare("UPDATE research_graph_campaign SET is_default = 0 WHERE campaign_digest != ?").bind(campaign),
    db.prepare(
      "INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at) VALUES (?, 1, 0) "
      + "ON CONFLICT(campaign_digest) DO UPDATE SET is_default = 1",
    ).bind(campaign),
  ]);
}

// The same, for a CLI access token issued by the test's device flow.
export async function admittedLeadFor(db, token, campaign, options) {
  const grant = await db.prepare(
    "SELECT id AS grantId, user_id AS userId, subject, client_id AS clientId FROM participation_grant WHERE token_hash = ?",
  ).bind(sha256(token)).first();
  if (!grant) throw new Error("admittedLeadFor: unknown token");
  return admittedLead(db, grant, campaign, options);
}
