const MAX_RESPONSE_BYTES = 8 * 1024;
const GITHUB_LOGIN = /^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/;
const GITHUB_SUBJECT = /^[1-9][0-9]{0,15}$/;

export function validateAccountResponse(value) {
  // Browser-account invariant: before any account state is rendered, schema 1
  // provides one canonical lowercase GitHub login, one bounded nonzero numeric
  // subject encoded as a string, and exactly boolean publication/credit consent.
  const login = value?.account?.github_login;
  const subject = value?.account?.github_user_id;
  const publicProfile = value?.consent?.public_profile;
  const gitCredit = value?.consent?.git_credit;
  if (value?.schema_version !== 1 || typeof login !== "string" ||
      typeof subject !== "string" || !GITHUB_LOGIN.test(login) || !GITHUB_SUBJECT.test(subject) ||
      typeof publicProfile !== "boolean" || typeof gitCredit !== "boolean") {
    throw new Error("AUTH_ACCOUNT_RESPONSE_INVALID");
  }
  return { login, subject, publicProfile, gitCredit };
}

const CONTACT_CHANNELS = ["email", "signal", "whatsapp", "telegram", "matrix", "other"];

export function validateContactResponse(value) {
  // Contact invariant: schema 1, and either no contact or known channels with string values and
  // an optional string note. Nothing else from the response reaches the form.
  const contact = value?.contact;
  if (value?.schema_version !== 1 || contact === undefined) throw new Error("AUTH_CONTACT_RESPONSE_INVALID");
  if (contact === null) return null;
  const channels = contact?.channels;
  if (!channels || typeof channels !== "object" || Array.isArray(channels)
      || Object.entries(channels).some(([name, text]) => !CONTACT_CHANNELS.includes(name) || typeof text !== "string")
      || (contact.note !== null && typeof contact.note !== "string")) {
    throw new Error("AUTH_CONTACT_RESPONSE_INVALID");
  }
  return { channels: { ...channels }, note: contact.note };
}

export function validateSignOutResponse(value) {
  // Browser-sign-out invariant: navigation may follow only a schema-1 response
  // carrying the server's explicit signed_out === true confirmation.
  if (value?.schema_version !== 1 || value.signed_out !== true) {
    throw new Error("AUTH_SIGN_OUT_RESPONSE_INVALID");
  }
}

async function readBoundedJson(response) {
  // Auth response invariant: callers receive only an at-most-8-KiB, valid
  // UTF-8 JSON object in the one supported API schema. Size, encoding, shape,
  // and schema are established before status, identity, consent, errors, or
  // navigation data can affect browser state.
  if (!response || !response.body || typeof response.body.getReader !== "function") {
    throw new Error("AUTH_RESPONSE_INVALID");
  }
  const declared = response.headers?.get("content-length");
  if (declared !== null && declared !== undefined) {
    const length = Number(declared);
    if (!Number.isSafeInteger(length) || length < 0 || length > MAX_RESPONSE_BYTES) {
      throw new Error("AUTH_RESPONSE_INVALID");
    }
  }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) throw new Error("AUTH_RESPONSE_INVALID");
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) {
        await reader.cancel("auth response exceeds byte limit").catch(() => {});
        throw new Error("AUTH_RESPONSE_INVALID");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock?.();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("AUTH_RESPONSE_INVALID");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("AUTH_RESPONSE_INVALID");
  }
  if (value.schema_version !== 1) throw new Error("AUTH_RESPONSE_SCHEMA_UNSUPPORTED");
  return value;
}

export function createAccountApi({
  clearTimer = clearTimeout,
  fetchImpl,
  setTimer = setTimeout,
  timeoutMs = 4000,
}) {
  if (typeof fetchImpl !== "function") throw new Error("auth fetch implementation is required");
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error("auth request timeout must be positive");
  }
  return async function api(path, body) {
    const abortController = new AbortController();
    let timer = null;
    let timedOut = false;
    const timeout = new Promise((_, reject) => {
      timer = setTimer(() => {
        timedOut = true;
        abortController.abort();
        reject(new Error("AUTH_REQUEST_TIMEOUT"));
      }, timeoutMs);
    });
    const operation = (async () => {
      const response = await fetchImpl(`/api/auth/${path}`, {
        method: body === undefined ? "GET" : "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: body === undefined ? {} : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: abortController.signal,
      });
      const value = await readBoundedJson(response);
      if (!response.ok) {
        const code = value.error?.code;
        throw new Error(typeof code === "string" ? code : "AUTH_SERVICE_UNAVAILABLE");
      }
      return value;
    })();
    try {
      return await Promise.race([operation, timeout]);
    } catch (error) {
      if (timedOut) throw new Error("AUTH_REQUEST_TIMEOUT");
      throw error;
    } finally {
      if (timer !== null) clearTimer(timer);
    }
  };
}
