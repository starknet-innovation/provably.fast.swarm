import {
  createAccountApi,
  validateAccountResponse,
  validateContactResponse,
  validateSignOutResponse,
} from "./account-api.js";

const $ = (id) => document.getElementById(id);
const status = (text, error = false, state = "") => {
  $("status").textContent = text;
  $("status").dataset.error = String(error);
  $("status").dataset.state = error ? "" : state;
};

// Preferences arrive already set, so a permanently enabled Save button asks the
// reader to act when there is nothing to do. Track what the server last
// confirmed and only offer the button once a choice actually differs.
let saved = { publicProfile: false, gitCredit: false };
// While a consent write is in flight, the save button stays disabled no
// matter how the checkboxes change: a second concurrent write could let a
// slower response clobber a faster one and silently lose preferences.
let saving = false;
function syncDirty() {
  const dirty = $("public-profile").checked !== saved.publicProfile
    || $("git-credit").checked !== saved.gitCredit;
  $("save").disabled = saving || !dirty;
  $("save-hint").hidden = dirty || saving;
  $("save").textContent = saving ? "Saving\u2026"
    : dirty ? "Save preferences" : "Preferences saved";
}
const api = createAccountApi({ fetchImpl: fetch });
function showAccount(value) {
  // Validate the complete server projection before any account UI mutation.
  const account = validateAccountResponse(value);
  $("sign-in").hidden = true;
  $("account").hidden = false;
  $("account-heading").textContent = `@${account.login}`;
  $("public-profile").checked = account.publicProfile;
  $("git-credit").checked = account.gitCredit;
  saved = { publicProfile: account.publicProfile, gitCredit: account.gitCredit };
  syncDirty();
}
for (const id of ["public-profile", "git-credit"]) $(id).addEventListener("change", syncDirty);
async function load() {
  try {
    const config = await api("status");
    if (config.github_sign_in !== "AVAILABLE") {
      status("GitHub sign-in is not connected yet. You can still explore the research.");
      return;
    }
    try {
      showAccount(await api("identity"));
      status("Connected. These preferences are live.", false, "ready");
      await loadContact();
    } catch (error) {
      if (error.message !== "AUTHENTICATION_REQUIRED") throw error;
      $("sign-in").hidden = false;
      status(new URLSearchParams(location.search).has("login")
        ? "Sign-in did not finish. You can try again." : "Sign in to manage your contribution preferences.");
    }
  } catch { status("Sign-in is temporarily unavailable. Please try again.", true); }
}
$("sign-in").addEventListener("click", async () => {
  $("sign-in").disabled = true;
  try {
    const result = await api("sign-in/social", { provider: "github" });
    const url = new URL(result.url);
    if (url.origin !== "https://github.com" || url.pathname !== "/login/oauth/authorize") throw new Error();
    location.assign(url.href);
  } catch { status("Could not start GitHub sign-in. Please try again.", true); $("sign-in").disabled = false; }
});
$("consent").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (saving) return;
  saving = true; syncDirty();
  try {
    showAccount(await api("consent", { public_profile: $("public-profile").checked, git_credit: $("git-credit").checked }));
    status("Preferences saved.", false, "ready");
  } catch { status("Preferences were not saved. Please sign in again or retry.", true); }
  finally { saving = false; syncDirty(); }
});
// The optional contact: read after sign-in, saved whole, deleted on request.
const CHANNELS = ["email", "signal", "whatsapp", "telegram", "matrix", "other"];
function showContact(value) {
  const contact = validateContactResponse(value);
  for (const name of CHANNELS) $(`contact-${name}`).value = contact?.channels[name] ?? "";
  $("contact-note").value = contact?.note ?? "";
  $("contact-clear").hidden = contact === null;
}
async function loadContact() {
  try { showContact(await api("contact")); } catch { /* the form stays empty; saving still works */ }
}
$("contact").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(CHANNELS.map((name) => [name, $(`contact-${name}`).value.trim()])
    .filter(([, value]) => value));
  if (!Object.keys(body).length) { status("Give at least one way to reach you, or leave the form empty.", true); return; }
  const note = $("contact-note").value.trim();
  if (note) body.note = note;
  $("contact-save").disabled = true;
  try {
    showContact(await api("contact", body));
    status("Contact saved. Only the maintainers can read it.", false, "ready");
  } catch (error) {
    status(error.message === "REQUEST_INVALID" ? "Check the email address and keep each entry under 200 characters."
      : "Contact was not saved. Please sign in again or retry.", true);
  } finally { $("contact-save").disabled = false; }
});
$("contact-clear").addEventListener("click", async () => {
  $("contact-clear").disabled = true;
  try { showContact(await api("contact/clear", {})); status("Contact deleted.", false, "ready"); }
  catch { status("Contact was not deleted. Please retry.", true); }
  finally { $("contact-clear").disabled = false; }
});
$("sign-out").addEventListener("click", async () => {
  $("sign-out").disabled = true;
  try {
    validateSignOutResponse(await api("sign-out", {}));
    location.replace("/api/auth/account");
  }
  catch { status("Sign-out did not finish. Please retry.", true); $("sign-out").disabled = false; }
});
await load();
