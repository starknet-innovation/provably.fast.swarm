import assert from "node:assert/strict";
import test from "node:test";
import {
  createAccountApi,
  validateAccountResponse,
  validateContactResponse,
  validateSignOutResponse,
} from "../public/account-api.js";

const jsonResponse = (value, status = 200, headers = {}) => new Response(
  JSON.stringify(value),
  { status, headers: { "Content-Type": "application/json", ...headers } },
);

test("account API consumes a bounded same-origin response", async () => {
  const requests = [];
  const api = createAccountApi({
    fetchImpl: async (path, options) => {
      requests.push({ path, options });
      return jsonResponse({ schema_version: 1, github_sign_in: "AVAILABLE" });
    },
  });

  assert.deepEqual(await api("status"), {
    schema_version: 1,
    github_sign_in: "AVAILABLE",
  });
  assert.equal(requests[0].path, "/api/auth/status");
  assert.equal(requests[0].options.credentials, "same-origin");
  assert.equal(requests[0].options.cache, "no-store");
});

test("account API deadline covers a body that stalls after headers", async () => {
  let requestSignal;
  const api = createAccountApi({
    fetchImpl: async (_path, options) => {
      requestSignal = options.signal;
      return new Response(new ReadableStream({ start() {} }), { status: 200 });
    },
    setTimer: (callback) => { queueMicrotask(callback); return 1; },
    clearTimer() {},
    timeoutMs: 1,
  });

  await assert.rejects(api("status"), /AUTH_REQUEST_TIMEOUT/);
  assert.equal(requestSignal.aborted, true);
});

test("account API rejects oversized and malformed response bodies", async () => {
  const oversized = createAccountApi({
    fetchImpl: async () => jsonResponse(
      { ok: true },
      200,
      { "Content-Length": String(8 * 1024 + 1) },
    ),
  });
  await assert.rejects(oversized("status"), /AUTH_RESPONSE_INVALID/);

  const malformed = createAccountApi({
    fetchImpl: async () => new Response("not json", { status: 200 }),
  });
  await assert.rejects(malformed("status"), /AUTH_RESPONSE_INVALID/);
});

test("account API rejects missing and unsupported schemas before consumption", async () => {
  for (const body of [{ github_sign_in: "AVAILABLE" }, { schema_version: 2, github_sign_in: "AVAILABLE" }]) {
    const api = createAccountApi({ fetchImpl: async () => jsonResponse(body) });
    await assert.rejects(api("status"), /AUTH_RESPONSE_SCHEMA_UNSUPPORTED/);
  }
});

test("account API preserves typed authentication failures", async () => {
  const api = createAccountApi({
    fetchImpl: async () => jsonResponse(
      { schema_version: 1, error: { code: "AUTHENTICATION_REQUIRED" } },
      401,
    ),
  });
  await assert.rejects(api("identity"), /AUTHENTICATION_REQUIRED/);
});

test("account projection is validated atomically before browser use", () => {
  const valid = {
    schema_version: 1,
    account: { github_user_id: "73004", github_login: "valid-user" },
    consent: { public_profile: false, git_credit: true },
  };
  assert.deepEqual(validateAccountResponse(valid), {
    login: "valid-user",
    subject: "73004",
    publicProfile: false,
    gitCredit: true,
  });

  const invalid = [
    { ...valid, schema_version: 2 },
    { ...valid, account: { ...valid.account, github_login: "Invalid-User" } },
    { ...valid, account: { ...valid.account, github_login: 123 } },
    { ...valid, account: { ...valid.account, github_user_id: "not-numeric" } },
    { ...valid, account: { ...valid.account, github_user_id: 73004 } },
    { ...valid, account: { ...valid.account, github_user_id: "0" } },
    { ...valid, consent: { ...valid.consent, public_profile: "false" } },
    { ...valid, consent: { public_profile: false } },
  ];
  for (const value of invalid) {
    assert.throws(() => validateAccountResponse(value), /AUTH_ACCOUNT_RESPONSE_INVALID/);
  }
});

test("sign-out navigation requires explicit server confirmation", () => {
  assert.equal(validateSignOutResponse({ schema_version: 1, signed_out: true }), undefined);
  for (const value of [
    { schema_version: 1, signed_out: false },
    { schema_version: 1 },
    { schema_version: 1, signed_out: "true" },
    { schema_version: 2, signed_out: true },
  ]) {
    assert.throws(() => validateSignOutResponse(value), /AUTH_SIGN_OUT_RESPONSE_INVALID/);
  }
});

test("contact responses reach the form only in their one known shape", () => {
  assert.equal(validateContactResponse({ schema_version: 1, contact: null }), null);
  assert.deepEqual(validateContactResponse({ schema_version: 1,
    contact: { channels: { email: "me@example.org", telegram: "@me" }, note: null, created_at: 1, updated_at: 2 } }),
  { channels: { email: "me@example.org", telegram: "@me" }, note: null });
  for (const value of [{ schema_version: 2, contact: null }, { schema_version: 1 },
    { schema_version: 1, contact: { channels: { pigeon: "roof" }, note: null } },
    { schema_version: 1, contact: { channels: { email: 7 }, note: null } },
    { schema_version: 1, contact: { channels: [], note: null } },
    { schema_version: 1, contact: { channels: {}, note: 3 } }]) {
    assert.throws(() => validateContactResponse(value), /AUTH_CONTACT_RESPONSE_INVALID/);
  }
});
