// Device approval UI. It reads the signed-in account and its CLI grants,
// previews a code the user supplies, and posts explicit decisions. It never
// renders or handles token material.
import { devicePost as post } from "./device-api.js";
import { createAccountApi } from "./account-api.js";

const $ = (id) => document.getElementById(id);
const views = { code: $("code-view"), confirm: $("confirm-view"), done: $("done-view") };
const steps = { code: $("step-code"), github: $("step-github"), approve: $("step-approve") };
const userCode = $("user-code");
const codeError = $("code-error");
const continueButton = $("continue");
const approveButton = $("approve");
const denyButton = $("deny");
const status = $("status");
const api = createAccountApi({ fetchImpl: fetch });

// A code survives the GitHub round trip in this tab only, and only for the
// lifetime the service gives a device code.
const CODE_KEY = "pvfast.device.code";
const CODE_LIFETIME_MS = 10 * 60_000;
const CODE_PATTERN = /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;
const SCOPES = {
  "patches:submit": "Submit patches",
  "submissions:read": "Read your submissions",
  "proposals:write": "Propose research records",
  "claims:write": "Claim work",
  "bulletin:write": "Post to the bulletin",
};
const CLIENTS = { "pvfast-cli": "pvfast CLI" };
const ERRORS = {
  REQUEST_INVALID: "Codes look like ABCD-1234.",
  DEVICE_UNKNOWN: "That code expired or was already used. Run pvfast remote login again.",
  RATE_LIMITED: "Too many tries. Wait a minute, then try again.",
  AUTH_NOT_CONFIGURED: "Sign-in is not available right now.",
};
const UNAVAILABLE = "Could not reach provably.fast. Try again.";

let signedIn = false;
let login = null;
let code = "";
// The previewed request, and a counter that retires the watch of an earlier approval.
let request = null;
let approval = 0;
let expiryTimer = null;
let codeRejected = false;

// The alphabet has no I, L, O or U, so the look-alikes a person types for its
// digits are read as those digits.
function normalize(raw) {
  const chars = raw.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0")
    .replace(/[^0-9A-Z]/g, "").slice(0, 8);
  return chars.length > 4 ? `${chars.slice(0, 4)}-${chars.slice(4)}` : chars;
}

function remember(value) {
  try { sessionStorage.setItem(CODE_KEY, JSON.stringify({ code: value, at: Date.now() })); } catch {}
}

function forget() {
  try { sessionStorage.removeItem(CODE_KEY); } catch {}
}

function recalled() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(CODE_KEY) ?? "null");
    if (typeof saved?.code === "string" && Date.now() - saved.at < CODE_LIFETIME_MS) {
      return normalize(saved.code);
    }
  } catch {}
  return "";
}

function progress(phase) {
  const ready = CODE_PATTERN.test(code) && !codeRejected;
  const approved = phase === "done" && views.done.dataset.kind !== "denied";
  const states = {
    code: ready || phase !== "code" ? "done" : "current",
    github: signedIn ? "done" : ready ? "current" : "todo",
    approve: approved ? "done" : phase === "confirm" ? "current" : "todo",
  };
  for (const [name, item] of Object.entries(steps)) {
    item.dataset.state = states[name];
    if (states[name] === "current") item.setAttribute("aria-current", "step");
    else item.removeAttribute("aria-current");
  }
}

function show(name, focus) {
  $("loading").hidden = true;
  for (const [key, view] of Object.entries(views)) view.hidden = key !== name;
  progress(name);
  focus?.focus();
  // Steps animate between states only after the first render, not on load.
  requestAnimationFrame(() => { $("steps").dataset.ready = ""; });
}

function say(text, error = false) {
  status.hidden = !text;
  status.textContent = text;
  status.dataset.error = String(error);
}

function fieldError(text) {
  codeRejected = Boolean(text);
  codeError.hidden = !text;
  codeError.textContent = text;
  userCode.setAttribute("aria-invalid", String(Boolean(text)));
}

function busy(buttons, on) {
  for (const button of buttons) {
    button.disabled = on;
    button.setAttribute("aria-busy", String(on));
  }
}

function syncContinue() {
  $("continue-label").textContent = signedIn ? "Continue" : "Continue with GitHub";
  continueButton.querySelector(".gh").toggleAttribute("hidden", signedIn);
  $("github-note").hidden = signedIn;
}

// Agent ids are long; show both ends and keep the whole id on hover.
function shortAgent(id) {
  return id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-5)}` : id;
}

function minutesUntil(epochMs) {
  return Math.max(0, Math.ceil((epochMs - Date.now()) / 60_000));
}

function timeLeft(epochMs) {
  const minutes = minutesUntil(epochMs);
  return minutes >= 60 ? `${Math.floor(minutes / 60)} h left` : `${minutes} min left`;
}

function showCode(message = "") {
  clearInterval(expiryTimer);
  userCode.value = code;
  $("code-heading").textContent = CODE_PATTERN.test(code) && !message ? "Check your code" : "Enter your code";
  syncContinue();
  fieldError(message);
  show("code", userCode);
  if (message) userCode.select();
}

async function readState() {
  const response = await fetch("/api/auth/device/state", { cache: "no-store" });
  if (response.status === 401) return null;
  const value = await response.json().catch(() => null);
  if (!response.ok) throw new Error(value?.error?.code ?? "AUTH_SERVICE_UNAVAILABLE");
  if (value?.schema_version !== 1 || !Array.isArray(value.grants)) throw new Error("AUTH_RESPONSE_INVALID");
  return value;
}

function renderGrants(grants) {
  const active = grants.filter((grant) => grant.state === "ACTIVE");
  $("grants").hidden = active.length === 0;
  $("grant-count").textContent = String(active.length);
  const rows = active.map((grant) => {
    const row = document.createElement("div");
    row.className = "grant-row";
    const main = document.createElement("div");
    main.className = "grant-main";
    const name = document.createElement("span");
    name.className = "grant-name";
    name.textContent = CLIENTS[grant.client_id] ?? grant.client_id;
    const meta = document.createElement("span");
    meta.className = "grant-meta";
    meta.textContent = `${shortAgent(grant.agent_instance_id)} · ${timeLeft(grant.expires_at)}`;
    meta.title = grant.agent_instance_id;
    main.append(name, meta);
    const revoke = document.createElement("button");
    revoke.type = "button";
    revoke.className = "quiet";
    revoke.textContent = "Revoke";
    revoke.addEventListener("click", async () => {
      busy([revoke], true);
      const result = await post("/api/auth/device/revoke", { grant_id: grant.grant_id });
      if (result.ok) {
        say("Revoked. That terminal is signed out.");
        await refreshGrants();
      } else {
        say(ERRORS[result.value?.error?.code] ?? UNAVAILABLE, true);
        busy([revoke], false);
      }
    });
    row.append(main, revoke);
    return row;
  });
  $("active").replaceChildren(...rows);
  return active;
}

// null when the grants could not be read, so a failed read never looks like none.
async function refreshGrants() {
  try {
    const state = await readState();
    return state ? renderGrants(state.grants) : null;
  } catch {
    return null;
  }
}

async function accountLogin() {
  try { return (await api("identity")).account.github_login; } catch { return null; }
}

function describe(previewed) {
  request = previewed;
  $("confirm-code").textContent = code;
  $("confirm-account").textContent = `@${login}`;
  $("confirm-access").replaceChildren(...previewed.scopes.map((scope) => {
    const tag = document.createElement("span");
    tag.className = "scope";
    tag.textContent = SCOPES[scope] ?? scope;
    return tag;
  }));
  // Results the agent already submitted without a name move to this account on approval.
  const unclaimed = Number.isSafeInteger(previewed.unclaimed_jobs) ? previewed.unclaimed_jobs : 0;
  $("confirm-claim").hidden = unclaimed === 0;
  $("confirm-claim").textContent = unclaimed === 0 ? "" : `Approving also puts ${unclaimed} result${
    unclaimed === 1 ? "" : "s"} this agent already submitted under @${login}.`;
  const tick = () => {
    const minutes = minutesUntil(previewed.expires_at);
    if (minutes === 0) return showCode(ERRORS.DEVICE_UNKNOWN);
    $("confirm-expiry").textContent = `In ${minutes} min`;
  };
  tick();
  clearInterval(expiryTimer);
  expiryTimer = setInterval(tick, 15_000);
}

// Every refusal leaves the page somewhere it can act: signed out goes back to
// sign-in, a bad or spent code back to the code field, anything else a retry.
function refused(result) {
  const reason = result.value?.error?.code ?? "AUTH_SERVICE_UNAVAILABLE";
  if (reason === "AUTHENTICATION_REQUIRED" || reason === "IDENTITY_OBSERVATION_REQUIRED") {
    signedIn = false;
    return showCode("Sign in with GitHub again to continue.");
  }
  if (reason === "DEVICE_UNKNOWN" || reason === "REQUEST_INVALID") {
    forget();
    return showCode(ERRORS[reason]);
  }
  say(ERRORS[reason] ?? UNAVAILABLE, true);
  if (!$("loading").hidden) showCode();
}

async function preview() {
  busy([continueButton], true);
  say("");
  // Approval names the account that receives the grant, so it is never offered
  // without that account.
  login = login ?? await accountLogin();
  if (!login) {
    busy([continueButton], false);
    say("Could not confirm which GitHub account is signed in. Reload to try again.", true);
    if (!$("loading").hidden) showCode();
    return;
  }
  const result = await post("/api/auth/device/preview", { user_code: code });
  busy([continueButton], false);
  if (!result.ok) return refused(result);
  describe(result.value.request);
  show("confirm", $("confirm-heading"));
}

async function signIn() {
  busy([continueButton], true);
  try {
    const result = await api("sign-in/social", { provider: "github", return_to: "device" });
    const url = new URL(result.url);
    if (url.origin !== "https://github.com" || url.pathname !== "/login/oauth/authorize") throw new Error();
    location.assign(url.href);
  } catch {
    busy([continueButton], false);
    say("Could not start GitHub sign-in. Try again.", true);
  }
}

function finish(kind, heading, detail, agent = "") {
  clearInterval(expiryTimer);
  views.done.dataset.kind = kind;
  $("done-heading").textContent = heading;
  $("done-detail").textContent = detail;
  $("done-agent").hidden = !agent;
  $("done-agent").textContent = shortAgent(agent);
  $("done-agent").title = agent;
  show("done", $("done-heading"));
}

// The terminal redeems an approval by polling, which creates a grant carrying the
// approved request's id. Only that grant says this terminal is connected, and a
// watch stops as soon as a later approval begins.
async function watchTerminal(requestId, generation, named = "") {
  const deadline = Date.now() + 90_000;
  let unreadable = false;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    if (generation !== approval) return;
    const grants = await refreshGrants();
    if (generation !== approval) return;
    unreadable = grants === null;
    const grant = grants?.find((candidate) => candidate.request_id === requestId);
    if (grant) {
      return finish("connected", "Terminal connected", `${named}You can close this tab.`, grant.agent_instance_id);
    }
  }
  finish("approved", "Approved", named + (unreadable
    ? "This page could not check your terminal; it continues on its own."
    : "Nothing has picked this approval up yet. Go back to your terminal or agent and let it go on; "
      + "if it stopped waiting, run its sign-in again."));
}

async function decide(approve) {
  busy([approveButton, denyButton], true);
  // The server admits a decision only inside the preview's window, which can close
  // while the code still lives; the same code is previewed again first when it has.
  if (Date.now() >= request.approve_before - 15_000) {
    const renewed = await post("/api/auth/device/preview", { user_code: code });
    if (!renewed.ok) {
      busy([approveButton, denyButton], false);
      return refused(renewed);
    }
    request = renewed.value.request;
  }
  const result = await post("/api/auth/device/decision", { user_code: code, approve });
  busy([approveButton, denyButton], false);
  if (!result.ok) return refused(result);
  const requestId = request.request_id;
  forget();
  code = "";
  request = null;
  if (!approve) return finish("denied", "Request denied", "Nothing was granted to that terminal.");
  approval += 1;
  const claimed = Number.isSafeInteger(result.value?.claimed_jobs) ? result.value.claimed_jobs : 0;
  const named = claimed === 0 ? "" : `${claimed} result${claimed === 1 ? " is" : "s are"} now under your name. `;
  // A terminal that waits picks the approval up within seconds; an agent that showed the code and
  // stopped (pvfast remote login --no-wait, a lab's join.sh) picks it up when it runs again.
  finish("waiting", "Approved", `${named}Go back to your terminal or agent: it finishes signing in on its next step.`);
  await watchTerminal(requestId, approval, named);
}

userCode.addEventListener("input", () => {
  const value = normalize(userCode.value);
  if (userCode.value !== value) userCode.value = value;
  fieldError("");
});

views.code.addEventListener("submit", async (event) => {
  event.preventDefault();
  code = normalize(userCode.value);
  userCode.value = code;
  if (!CODE_PATTERN.test(code)) return fieldError(ERRORS.REQUEST_INVALID);
  remember(code);
  progress("code");
  if (signedIn) await preview();
  else await signIn();
});
approveButton.addEventListener("click", () => decide(true));
denyButton.addEventListener("click", () => decide(false));
$("again").addEventListener("click", () => {
  approval += 1;
  say("");
  showCode();
});

async function load() {
  const params = new URLSearchParams(location.search);
  const linked = params.get("code");
  const failedSignIn = params.get("login") === "failed";
  // Keep the code out of the address bar and history once it has been read.
  if (location.search) history.replaceState(null, "", location.pathname);
  // Only a code that arrives now starts a lifetime; a recalled one keeps its own.
  code = normalize(linked ?? "");
  if (CODE_PATTERN.test(code)) remember(code);
  else code = recalled();
  let state;
  try {
    state = await readState();
  } catch (error) {
    $("loading").hidden = true;
    say(ERRORS[error.message] ?? UNAVAILABLE, true);
    return;
  }
  signedIn = state !== null;
  if (signedIn) {
    renderGrants(state.grants);
    login = await accountLogin();
  }
  if (failedSignIn) say("GitHub sign-in did not finish. Try again.", true);
  if (signedIn && CODE_PATTERN.test(code)) return preview();
  showCode();
}

load();
