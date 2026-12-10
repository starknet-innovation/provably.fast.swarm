import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { LocalD1Database } from "./local-d1.mjs";

async function apply(db, name) {
  const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
  await db.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
}

async function seedAccount(db, userId, subject) {
  await db.prepare(
    'INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt") VALUES (?, ?, ?, 1, 0, 0)',
  ).bind(userId, userId, `${userId}@example.test`).run();
  await db.prepare(
    'INSERT INTO account (id, issuer, "accountId", "providerId", "userId", "createdAt", "updatedAt") ' +
    "VALUES (?, 'https://github.com', ?, 'github', ?, 0, 0)",
  ).bind(`acct-${userId}`, subject, userId).run();
}

async function saveConsent(db, userId, subject, publicProfile, gitCredit) {
  await db.prepare(
    "INSERT INTO consent_event (id, user_id, subject, public_profile, git_credit, recorded_at) VALUES (?, ?, ?, ?, ?, 1)",
  ).bind(`saved-${userId}`, userId, subject, publicProfile, gitCredit).run();
  await db.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, ?, ?)")
    .bind(userId, publicProfile, gitCredit).run();
}

test("0018 shows every GitHub profile, keeps Git credit, and backs the flip with a retained event", async () => {
  const db = new LocalD1Database();
  await apply(db, "0001_better_auth.sql");
  await apply(db, "0002_identity.sql");
  await seedAccount(db, "hid", "101");
  await saveConsent(db, "hid", "101", 0, 1);
  await seedAccount(db, "never", "102");
  await seedAccount(db, "shown", "103");
  await saveConsent(db, "shown", "103", 1, 0);
  const before = Date.now();
  await apply(db, "0018_profile_shown_by_default.sql");

  const consent = (await db.prepare(
    "SELECT user_id, public_profile, git_credit FROM participant_consent ORDER BY user_id",
  ).all()).results.map((row) => [row.user_id, row.public_profile, row.git_credit]);
  assert.deepEqual(consent, [["hid", 1, 1], ["never", 1, 0], ["shown", 1, 0]]);

  const events = (await db.prepare(
    "SELECT id, user_id, subject, public_profile, git_credit, recorded_at FROM consent_event WHERE id NOT LIKE 'saved-%' ORDER BY user_id",
  ).all()).results;
  assert.deepEqual(events.map((row) => [row.user_id, row.subject, row.public_profile, row.git_credit]),
    [["hid", "101", 1, 1], ["never", "102", 1, 0]]);
  for (const row of events) {
    // Same shape the contribution verifier accepts for retained event ids.
    assert.match(row.id, /^[a-f0-9]{32}$/);
    assert.ok(Math.abs(row.recorded_at - before) < 60_000, "recorded_at is migration time in ms");
  }
  // The latest event per account, which consent snapshots read, now shows the profile.
  const latest = (await db.prepare(
    "SELECT user_id, public_profile FROM consent_event e WHERE rowid = " +
    "(SELECT MAX(rowid) FROM consent_event WHERE user_id = e.user_id) ORDER BY user_id",
  ).all()).results.map((row) => [row.user_id, row.public_profile]);
  assert.deepEqual(latest, [["hid", 1], ["never", 1], ["shown", 1]]);
});
