import assert from "node:assert/strict";
import test from "node:test";
import { exportPage } from "../src/admin.ts";

const rows = (count, bytes = 10) =>
  Array.from({ length: count }, (_, index) => ({ sequence: index + 1, body: "x".repeat(bytes) }));

test("an export page carries up to its row limit, with a cursor only when the query may have more", () => {
  // 2026-10-15: two-row pages had the lead admitters sending about 242,000 export requests a day.
  assert.deepEqual(exportPage("proposal", rows(3), 100),
    { schema_version: 1, kind: "proposal", rows: rows(3), next_cursor: null });
  const full = exportPage("proposal", rows(100), 100);
  assert.equal(full.rows.length, 100);
  assert.equal(full.next_cursor, 100);
  assert.deepEqual(exportPage("proposal", [], 100).rows, []);
  assert.equal(exportPage("proposal", [], 100).next_cursor, null);
});

test("an export page stops at whole rows within its byte budget, and always moves the cursor", () => {
  // The maintainer client reads at most 1 MiB of a response.
  const cut = exportPage("submission", rows(3, 400), 100, 1000);
  assert.deepEqual(cut.rows.map((row) => row.sequence), [1, 2]);
  assert.equal(cut.next_cursor, 2);
  const oversized = exportPage("submission", rows(2, 5000), 2, 1000);
  assert.deepEqual(oversized.rows.map((row) => row.sequence), [1]);
  assert.equal(oversized.next_cursor, 1);
  const json = JSON.stringify(exportPage("proposal", rows(100, 20_000), 100));
  assert.ok(new TextEncoder().encode(json).length < 1_048_576);
});
