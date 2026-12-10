import assert from "node:assert/strict";
import test from "node:test";
import { devicePost } from "../public/device-api.js";

test("device API converts network rejection into a visible typed failure", async () => {
  const result = await devicePost("/api/auth/device/decision", {}, async () => {
    throw new Error("synthetic network failure");
  });
  assert.deepEqual(result, {
    ok: false,
    value: { schema_version: 1, error: { code: "AUTH_SERVICE_UNAVAILABLE" } },
  });
});

test("device API keeps browser credentials same-origin", async () => {
  let observed;
  const result = await devicePost("/api/auth/device/revoke", { grant_id: "g" },
    async (path, options) => {
      observed = { path, options };
      return Response.json({ schema_version: 1, revoked: true });
    });
  assert.equal(result.ok, true);
  assert.equal(observed.path, "/api/auth/device/revoke");
  assert.equal(observed.options.credentials, "same-origin");
  assert.equal(observed.options.cache, "no-store");
});
