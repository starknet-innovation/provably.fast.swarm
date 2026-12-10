"use strict";

(function exposeAuthNav(root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastAuthNav = api;
})(typeof globalThis === "object" ? globalThis : this, (root) => {
  const maxResponseBytes = 8 * 1024;
  const outcomeCodes = new Set([
    "AUTH_ACTION_UNAVAILABLE",
    "AUTH_IDENTITY_INVALID",
    "AUTH_NOT_CONFIGURED",
    "AUTH_REQUEST_TIMEOUT",
    "AUTH_RESPONSE_INVALID",
    "AUTH_SERVICE_UNAVAILABLE",
    "SIGN_IN_DESTINATION_INVALID",
    "SIGN_IN_FAILED",
  ]);

  function canonicalLogin(value) {
    return typeof value === "string" && /^(?!-)[a-z0-9-]{1,39}(?<!-)$/.test(value)
      ? value
      : null;
  }

  async function boundedJson(response, readBoundedResponse, allowErrorStatus = false) {
    const readable = allowErrorStatus && !response.ok
      ? new Response(response.body, { status: 200, headers: response.headers })
      : response;
    const bytes = await readBoundedResponse(readable, maxResponseBytes);
    if (!bytes) throw new Error("AUTH_RESPONSE_INVALID");
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return JSON.parse(text);
  }

  function createAuthNav({
    // A string, or a function of the signed-in login (the v2 page's own person page).
    accountPath = "/api/auth/account",
    button,
    // A page the platform returns to after sign-in, by name ("you" for provably.fast/you).
    returnTo = null,
    canonicalDisplayLogin,
    clearTimer = clearTimeout,
    fetchImpl,
    location,
    readBoundedResponse,
    setTimer = setTimeout,
    timeoutMs = 4000,
    remoteAvatars = true,
  }) {
    if (!button || typeof fetchImpl !== "function" || !location || typeof readBoundedResponse !== "function") {
      throw new Error("auth navigation dependencies are required");
    }
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new Error("auth request timeout must be positive");
    const label = button.querySelector(".auth-label");
    const icon = button.querySelector(".auth-icon");
    let mark = icon;
    let markSubject = null;
    let state = "loading";
    let login = null;

    // Avatar invariant: the image address is built only from the bounded numeric
    // provider subject the identity endpoint returned, never from response text.
    // A failed load restores the GitHub mark rather than leaving a broken image.
    function showAvatar(subject) {
      const owner = button.ownerDocument;
      if (!remoteAvatars || !icon || !owner || !mark || !mark.replaceWith || markSubject === subject) return;
      markSubject = subject;
      const avatar = owner.createElement("img");
      avatar.className = "auth-icon auth-avatar";
      avatar.alt = "";
      avatar.referrerPolicy = "no-referrer";
      avatar.src = `https://avatars.githubusercontent.com/u/${subject}?size=68`;
      avatar.addEventListener("error", () => { if (mark === avatar) showMark(icon); }, { once: true });
      showMark(avatar);
    }

    function showMark(next) {
      if (mark === next || !mark || !mark.replaceWith) return;
      if (next === icon) markSubject = null;
      mark.replaceWith(next);
      mark = next;
    }

    // Display-case invariant: only the letter case of the stored canonical login
    // may change, and only while that same login is still the rendered one.
    function showCanonicalCase(current) {
      const resolve = canonicalDisplayLogin
        || (root.PvfastSubmissionFeedback && root.PvfastSubmissionFeedback.canonicalLogin);
      if (typeof resolve !== "function") return;
      Promise.resolve(resolve(fetchImpl, current)).then((display) => {
        if (state === "authenticated" && login === current
            && typeof display === "string" && display.toLowerCase() === current) {
          label.textContent = `@${display}`;
        }
      }, () => {});
    }

    function render(nextState, nextLogin = null, subject = null) {
      state = nextState;
      login = nextLogin;
      button.dataset.authState = state;
      button.classList.toggle("signed-in", state === "authenticated");
      button.disabled = state === "loading";
      if (state === "authenticated") {
        label.textContent = `@${login}`;
        showAvatar(subject);
        showCanonicalCase(login);
        button.setAttribute("aria-label", `GitHub account @${login}. ${typeof accountPath === "function" ? "Open your page" : "Open contribution preferences"}.`);
        button.title = `Signed in as @${login}`;
      } else if (state === "anonymous") {
        showMark(icon);
        label.textContent = "Sign in";
        button.setAttribute("aria-label", "Sign in with GitHub");
        button.title = "Sign in with GitHub";
      } else if (state === "unavailable") {
        showMark(icon);
        label.textContent = "Retry";
        button.setAttribute("aria-label", "Retry GitHub sign-in");
        button.title = "Retry GitHub sign-in";
      } else {
        label.textContent = "GitHub";
        button.setAttribute("aria-label", "Checking GitHub sign-in");
        button.title = "Checking GitHub sign-in";
      }
      if (typeof root.dispatchEvent === "function" && typeof root.CustomEvent === "function"
          && state !== "loading") {
        root.dispatchEvent(new root.CustomEvent("pvfast-auth-changed", { detail: { state, login } }));
      }
    }

    function outcome(error, fallback) {
      const code = error instanceof Error && outcomeCodes.has(error.message) ? error.message : fallback;
      return { ok: false, code };
    }

    // Auth-request deadline invariant: a response is consumed only when its
    // same-origin request completes within the configured positive deadline.
    // Expiry aborts the transport and returns the closed AUTH_REQUEST_TIMEOUT
    // outcome; a late response can never navigate or alter authenticated UI.
    async function request(path, options, consume) {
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
      try {
        try {
          const operation = (async () => {
            const response = await fetchImpl(
              `/api/auth/${path}`,
              { ...options, signal: abortController.signal },
            );
            return consume(response);
          })();
          return await Promise.race([operation, timeout]);
        } catch (error) {
          if (timedOut) throw new Error("AUTH_REQUEST_TIMEOUT");
          throw error;
        }
      } finally {
        if (timer !== null) clearTimer(timer);
      }
    }

    async function refresh() {
      render("loading");
      try {
        const status = await request("status", {
          method: "GET", credentials: "same-origin", cache: "no-store",
        }, async (response) => {
          if (!response.ok) throw new Error("AUTH_SERVICE_UNAVAILABLE");
          return boundedJson(response, readBoundedResponse);
        });
        if (status.schema_version !== 1 || status.github_sign_in !== "AVAILABLE") {
          render("unavailable");
          return { ok: false, code: "AUTH_NOT_CONFIGURED" };
        }
        // The browser holds no session cookie: signed out, with no identity read (its 401 is an
        // error in the console of every signed-out visitor).
        if (status.signed_in === false) {
          render("anonymous");
          return { ok: true, state: "anonymous" };
        }
        const identity = await request("identity", {
          method: "GET", credentials: "same-origin", cache: "no-store",
        }, async (response) => {
          if (response.status === 401) {
            const failure = await boundedJson(response, readBoundedResponse, true);
            if (
              failure.schema_version !== 1
              || !failure.error
              || failure.error.code !== "AUTHENTICATION_REQUIRED"
            ) throw new Error("AUTH_RESPONSE_INVALID");
            return null;
          }
          if (!response.ok) throw new Error("AUTH_SERVICE_UNAVAILABLE");
          return boundedJson(response, readBoundedResponse);
        });
        if (identity === null) {
          render("anonymous");
          return { ok: true, state: "anonymous" };
        }
        // Authenticated-display invariant: only the bounded numeric provider
        // subject and canonical login returned by the same-origin identity
        // endpoint may create a signed-in header state.
        const nextLogin = identity.schema_version === 1
          && identity.account
          && /^[1-9][0-9]{0,15}$/.test(identity.account.github_user_id)
          ? canonicalLogin(identity.account.github_login)
          : null;
        if (!nextLogin) throw new Error("AUTH_IDENTITY_INVALID");
        render("authenticated", nextLogin, identity.account.github_user_id);
        return { ok: true, state: "authenticated" };
      } catch (error) {
        render("unavailable");
        return outcome(error, "AUTH_SERVICE_UNAVAILABLE");
      }
    }

    async function activate() {
      // Retry-navigation invariant: unavailable or stale UI state grants no
      // navigation authority. A fresh status and identity round must establish
      // anonymous or authenticated state before OAuth/account navigation.
      if (state === "unavailable") {
        const refreshed = await refresh();
        if (!refreshed.ok) return refreshed;
      }
      if (state === "authenticated") {
        location.assign(typeof accountPath === "function" ? accountPath(login) : accountPath);
        return { ok: true, state: "authenticated" };
      }
      if (state !== "anonymous") return { ok: false, code: "AUTH_ACTION_UNAVAILABLE" };
      button.disabled = true;
      try {
        const signIn = (body) => request("sign-in/social", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }, async (response) => {
          // A platform that does not know the return page refuses it; sign in without it.
          if (response.status === 400 && body.return_to) return null;
          if (!response.ok) throw new Error("SIGN_IN_FAILED");
          return boundedJson(response, readBoundedResponse);
        });
        const result = (returnTo && await signIn({ provider: "github", return_to: returnTo }))
          || await signIn({ provider: "github" });
        if (result.schema_version !== 1) throw new Error("AUTH_RESPONSE_INVALID");
        const destination = new URL(result.url);
        // OAuth-navigation invariant: the public page may navigate only to
        // GitHub's exact authorization endpoint or the same-origin account
        // page; response-controlled hosts and paths never become destinations.
        if (destination.origin !== "https://github.com" || destination.pathname !== "/login/oauth/authorize") {
          throw new Error("SIGN_IN_DESTINATION_INVALID");
        }
        location.assign(destination.href);
        return { ok: true, state: "redirecting" };
      } catch (error) {
        render("anonymous");
        return outcome(error, "SIGN_IN_FAILED");
      }
    }

    render("loading");
    return { activate, refresh };
  }

  return { canonicalLogin, createAuthNav };
});

if (typeof window === "object" && typeof document === "object") {
  const button = document.getElementById("github-auth");
  if (button && window.PvfastRefresh) {
    const controller = window.PvfastAuthNav.createAuthNav({
      // The v2 page sends a signed-in click to the person's own page; a topic site's static pages
      // send it to the same page in their workshop.
      accountPath: button.dataset.accountPath === "person" ? (login) => `#/people/${login}`
        : button.dataset.accountPath === "workshop" ? (login) => `/workshop#/people/${login}`
        : button.dataset.accountPath === "you" ? "/you" : undefined,
      button,
      // provably.fast's own pages come back to Your work after sign-in.
      returnTo: button.dataset.returnTo === "you" ? "you" : null,
      remoteAvatars: document.querySelector('meta[name="pf-private"]')?.content !== "1",
      fetchImpl: window.fetch.bind(window),
      location: window.location,
      readBoundedResponse: window.PvfastRefresh.readBoundedResponse,
    });
    button.addEventListener("click", controller.activate);
    controller.refresh();
  }
}
