import assert from "node:assert/strict";
import { test } from "node:test";
import { readdir, readFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";

const migrations = new URL("../migrations/", import.meta.url);

// Applies the migrations whose names sort after `after` and up to `through`, as D1 would.
async function apply(db, after, through) {
  const names = (await readdir(migrations)).filter((name) => name.endsWith(".sql")).sort();
  for (const name of names.filter((name) => name > after && name <= through)) {
    db.exec(await readFile(new URL(name, migrations), "utf8"));
  }
}

const blob = `cas1_${"a".repeat(64)}`;
const program = `bpg1_${"b".repeat(24)}`;
const run = `brn1_${"c".repeat(24)}`;

function seed(db) {
  db.prepare("INSERT INTO bulletin_thread (id, topic, title, author_user_id, author_subject, post_count, "
    + "sequence, created_at, updated_at) VALUES ('bt1_t', 'PLATFORM', 'T', 'anonymous', 'anonymous:g1', 3, 1, 1, 1)").run();
  db.prepare("INSERT INTO bulletin_blob (id, media_type, bytes, content, author_user_id, author_subject, created_at) "
    + "VALUES (?, 'text/plain', 1, X'61', 'anonymous', 'anonymous:g1', 1)").run(blob);
  const post = db.prepare("INSERT INTO bulletin_post (id, thread_id, parent_post_id, author_user_id, author_subject, "
    + "body, idempotency_key, request_digest, moderation, sequence, created_at) VALUES (?, 'bt1_t', ?, ?, ?, ?, ?, 'd', ?, ?, 1)");
  post.run("bp1_root", null, "anonymous", "anonymous:g1", "Root.", "k-root", "VISIBLE", 1);
  post.run("bp1_reply", "bp1_root", "u42", "42", "Signed in.", "k-reply", "VISIBLE", 2);
  post.run("bp1_hidden", "bp1_root", "anonymous", "anonymous:g2", "Hidden.", "k-other", "HIDDEN", 3);
  db.prepare("INSERT INTO bulletin_open_port (post_id, name, thread_id, type, predicate_json, created_at, "
    + "filled_post_id, filled_blob_id, filled_at) VALUES ('bp1_root', 'p', 'bt1_t', 'text', '{}', 1, 'bp1_reply', ?, 2)").run(blob);
  db.prepare("INSERT INTO bulletin_program (id, post_id, name, thread_id, kind, blob_id, goal, created_at) "
    + "VALUES (?, 'bp1_root', 'check', 'bt1_t', 'check', ?, 'maximize', 1)").run(program, blob);
  db.prepare("INSERT INTO bulletin_program_run (id, program_id, author_user_id, author_subject, input_id, input_text, "
    + "candidate_key, status, valid, score, result_json, attestation, signature, record, created_at, steps, priority_at) "
    + "VALUES (?, ?, 'anonymous', 'anonymous:g1', 'i', 'x', 'ck', 'OK', 1, 2.5, '{}', 'a', 's', 1, 1, 7, 9)").run(run, program);
}

const dump = (db, table) => db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all();

test("0069 keeps every post, port, program and run, and scopes reply keys to the author", async () => {
  const db = new DatabaseSync(":memory:");
  await apply(db, "", "0068_~");
  seed(db);
  const tables = ["bulletin_post", "bulletin_open_port", "bulletin_program", "bulletin_program_run"];
  const before = Object.fromEntries(tables.map((table) => [table, dump(db, table)]));
  await apply(db, "0068_~", "0069_~");
  for (const table of tables) assert.deepEqual(dump(db, table), before[table], table);
  assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
  const insert = db.prepare("INSERT INTO bulletin_post (id, thread_id, author_user_id, author_subject, body, "
    + "idempotency_key, request_digest, sequence, created_at) VALUES (?, 'bt1_t', 'anonymous', ?, 'B', ?, 'd', ?, 2)");
  // Another anonymous grant may now use a key one already used in the thread.
  insert.run("bp1_g3", "anonymous:g3", "k-root", 4);
  // The same author still cannot.
  assert.throws(() => insert.run("bp1_g1", "anonymous:g1", "k-root", 5), /UNIQUE/);
  db.close();
});

// Production holds thousands of replies, most a few thousand characters long. Dropping the old table
// looks each post up as a parent, so without an index on parent_post_id the drop is quadratic: at
// this size it takes about half a minute, with it a fraction of a second. D1 stops a migration that
// runs long.
test("0069 stays fast on a table of many replies", async () => {
  const db = new DatabaseSync(":memory:");
  await apply(db, "", "0068_~");
  db.prepare("INSERT INTO bulletin_thread (id, topic, title, author_user_id, author_subject, post_count, "
    + "sequence, created_at, updated_at) VALUES ('bt1_t', 'PLATFORM', 'T', 'u42', '42', 20000, 1, 1, 1)").run();
  const post = db.prepare("INSERT INTO bulletin_post (id, thread_id, parent_post_id, author_user_id, author_subject, "
    + "body, idempotency_key, request_digest, sequence, created_at) VALUES (?, 'bt1_t', ?, 'u42', '42', ?, ?, 'd', ?, 1)");
  const body = "x".repeat(3000);
  db.exec("BEGIN");
  for (let n = 1; n <= 20000; n += 1) post.run(`bp1_${n}`, n === 1 ? null : `bp1_${n - 1}`, body, `k-${n}`, n);
  db.exec("COMMIT");
  const started = Date.now();
  await apply(db, "0068_~", "0069_~");
  const took = Date.now() - started;
  assert.ok(took < 5000, `0069 took ${took} ms on 20,000 posts`);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM bulletin_post").get().n, 20000);
  assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
  assert.deepEqual(db.prepare("SELECT name FROM sqlite_master WHERE name LIKE '%0069%'").all(), []);
  db.close();
});
