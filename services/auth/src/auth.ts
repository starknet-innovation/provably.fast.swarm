import { betterAuth } from "better-auth";
import { SITES } from "./sites.ts";
import { admitByDomain, cookiePrefix, privateResearch, privateSubjectAllowed, verifiedMemberDomain } from "./private-research.ts";

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  AUTH_ENV: string;
  AUTH_ORIGIN: string;
  PRIVATE_RESEARCH?: string;
  PRIVATE_SITE_JSON?: string;
  PRIVATE_GITHUB_SUBJECTS?: string;
  PRIVATE_EMAIL_DOMAINS?: string;
  BETTER_AUTH_SECRET?: string;
  // 32 random bytes as hex: the key bulletin labels and new thread and post ids are keyed with
  // (actor.ts). Unset, every bulletin route that needs a label refuses.
  ACTOR_LABEL_KEY?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  EVALUATOR_API_SECRET?: string;
  INTERNAL_PROOF_EVALUATOR_SECRET?: string;
  // The Falcon evaluator's credential (the evaluator host), apart from the Stwo evaluator's.
  FALCON_EVALUATOR_SECRET?: string;
  // "open" lets Falcon submissions in; anything else refuses them (FALCON_NOT_OPEN).
  FALCON_INTAKE?: string;
  // "open" lets ML-DSA-44 submissions in; anything else refuses them (MLDSA_NOT_OPEN).
  MLDSA_INTAKE?: string;
  FALCON1024_INTAKE?: string;
  MLDSA87_INTAKE?: string;
  SLHDSA_INTAKE?: string;
  // "open" lets p256.provably.fast's submissions in; anything else refuses them (P256_NOT_OPEN).
  P256_INTAKE?: string;
  // "open" lets the recursion lane's submissions in; anything else refuses them (RECURSION_NOT_OPEN).
  RECURSION_INTAKE?: string;
  // "open" lets quantum.provably.fast's circuits in; anything else refuses them (QUANTUM_NOT_OPEN).
  QUANTUM_INTAKE?: string;
  // Public labels (participant_...) of the house agent: its own daily bulletin limits are
  // HOUSE_FACTOR times a participant's, it may post review and rerun intents from an anonymous
  // grant, and it still writes when anonymous writes are closed. Comma separated; unset, nobody.
  BULLETIN_HOUSE_ACTORS?: string;
  // "closed" refuses bulletin threads, posts and blobs from anonymous grants other than the house
  // agent (SIGN_IN_REQUIRED, reason ANONYMOUS_WRITES_CLOSED); anything else lets them write.
  BULLETIN_ANONYMOUS_WRITES?: string;
  // The maintainer's GitHub numeric id: the author of DISCUSSION_OUTCOME
  // records (internal #349). Unset, outcome admission fails closed.
  MAINTAINER_GITHUB_SUBJECT?: string;
  CF_VERSION_METADATA?: {
    id: string;
    tag?: string;
    timestamp?: string;
  };
}

export interface GithubIdentity {
  subject: string;
  login: string;
}

// Development origins are an explicit allowlist of exact values, never a
// pattern: the canonical loopback binding, and a second rehearsal port kept
// distinct from concurrently running local preview servers.
const DEVELOPMENT_ORIGINS = new Set(["http://127.0.0.1:8996", "http://127.0.0.1:8999"]);

export function originFor(env: Env): string {
  const privateConfig = privateResearch(env);
  if (env.AUTH_ENV === "production" && privateConfig && env.AUTH_ORIGIN === privateConfig.site.origin) {
    return env.AUTH_ORIGIN;
  }
  if (env.AUTH_ENV === "production" && !privateConfig && env.AUTH_ORIGIN === "https://provably.fast") {
    return env.AUTH_ORIGIN;
  }
  if (env.AUTH_ENV === "development" && DEVELOPMENT_ORIGINS.has(env.AUTH_ORIGIN)) {
    return env.AUTH_ORIGIN;
  }
  throw new Error("AUTH_CONFIGURATION_INVALID");
}

// The origins a browser may sign in and write from: provably.fast, and in production every
// challenge site (sites.ts), whose Worker forwards its visitors' requests here.
export function browserOrigins(env: Env): Set<string> {
  const origin = originFor(env);
  return new Set(env.AUTH_ENV === "production" && !privateResearch(env)
    ? [origin, ...SITES.map((site) => site.origin)] : [origin]);
}

export function isConfigured(env: Env): boolean {
  return Boolean(
    env.BETTER_AUTH_SECRET && env.BETTER_AUTH_SECRET.length >= 32 &&
    env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET,
  );
}

export function githubIdentity(profile: { id: number | string; login: string }) {
  const id = typeof profile.id === "string" && /^[1-9][0-9]{0,15}$/.test(profile.id)
    ? Number(profile.id) : profile.id;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0 ||
      typeof profile.login !== "string" ||
      !/^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/i.test(profile.login)) {
    throw new Error("GITHUB_IDENTITY_INVALID");
  }
  return { subject: String(id), login: profile.login.toLowerCase() };
}

type GithubEmail = { email: string; primary: boolean; verified: boolean };
type GithubProfile = { id: number | string; login: string; name?: string | null; email?: string | null; avatar_url?: string };

// Each GitHub read of the sign-in callback, its body included, ends within this.
export const GITHUB_READ_DEADLINE_MS = 10_000;

// One GitHub API read under a deadline that covers the request and its body. Past it the
// request is aborted and GITHUB_READ_TIMEOUT thrown: the sign-in fails with the Worker's
// generic service error and no session, so a stalled GitHub cannot hold the callback open.
// The body is read only for a 2xx answer.
export async function githubRead(url: string, headers: Record<string, string>,
    deadlineMs = GITHUB_READ_DEADLINE_MS): Promise<{ ok: boolean; body: unknown }> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error("GITHUB_READ_TIMEOUT"));
    }, deadlineMs);
  });
  const read = async () => {
    const response = await fetch(url, { headers, signal: controller.signal });
    return { ok: response.ok, body: response.ok ? await response.json() : null };
  };
  try {
    return await Promise.race([read(), expired]);
  } finally {
    clearTimeout(timer);
  }
}

// Used only when email domains are configured. It is the library's own lookup of the
// profile and its addresses, with one addition: an account that is not on the list is
// admitted when one of its verified addresses is at a configured domain. Both reads run
// under GITHUB_READ_DEADLINE_MS, a listed account's included.
async function githubUserInfoWithDomains(env: Env, accessToken: string | undefined,
    captureGithubIdentity?: (identity: GithubIdentity) => void) {
  const headers = { "User-Agent": "better-auth", Authorization: `Bearer ${accessToken}` };
  const profileRead = await githubRead("https://api.github.com/user", headers);
  if (!profileRead.ok) return null;
  const profile = profileRead.body as GithubProfile;
  const emailsRead = await githubRead("https://api.github.com/user/emails", headers);
  const emails = Array.isArray(emailsRead.body) ? emailsRead.body as GithubEmail[] : null;
  const identity = githubIdentity(profile);
  if (!privateSubjectAllowed(env, identity.subject)) {
    const domain = verifiedMemberDomain(env, emails);
    if (domain === null || !(await admitByDomain(env, identity.subject, domain))) {
      throw new Error("PRIVATE_MEMBERSHIP_REQUIRED");
    }
  }
  captureGithubIdentity?.(identity);
  if (!profile.email && emails) profile.email = (emails.find((e) => e.primary) ?? emails[0])?.email;
  const emailVerified = emails?.find((e) => e.email === profile.email)?.verified ?? false;
  return {
    user: { name: identity.login, email: profile.email, image: profile.avatar_url, emailVerified },
    // The whole profile GitHub sent, as the library's own lookup returns it.
    data: profile as never,
  };
}

export function createAuth(env: Env, captureGithubIdentity?: (identity: GithubIdentity) => void) {
  const origin = originFor(env);
  if (!isConfigured(env)) throw new Error("AUTH_NOT_CONFIGURED");
  return betterAuth({
    appName: "provably.fast",
    baseURL: origin,
    basePath: "/api/auth",
    secret: env.BETTER_AUTH_SECRET!,
    database: env.DB,
    trustedOrigins: [...browserOrigins(env)],
    telemetry: { enabled: false },
    logger: { disabled: true },
    // Unexpected library failures must reach the Worker's fixed-schema,
    // privacy-safe handler instead of Better Auth's raw default logger.
    onAPIError: { throw: true },
    emailAndPassword: { enabled: false },
    socialProviders: {
      github: {
        clientId: env.GITHUB_CLIENT_ID!,
        clientSecret: env.GITHUB_CLIENT_SECRET!,
        disableDefaultScope: true,
        scope: ["read:user", "user:email"],
        overrideUserInfoOnSignIn: true,
        ...(privateResearch(env)?.domains.size ? {
          getUserInfo: (token) => githubUserInfoWithDomains(env, token.accessToken, captureGithubIdentity),
        } : {}),
        mapProfileToUser: async (profile) => {
          const identity = githubIdentity(profile);
          if (!privateSubjectAllowed(env, identity.subject)) throw new Error("PRIVATE_MEMBERSHIP_REQUIRED");
          captureGithubIdentity?.(identity);
          // The mutable login is display data. The numeric provider account is
          // the identity, and the Worker observes this login only after the
          // browser presents a successfully issued session.
          return { name: identity.login };
        },
      },
    },
    account: {
      identityStrategy: "provider-id",
      // Better Auth 1.7.2 encrypts stored OAuth tokens with authenticated
      // XChaCha20-Poly1305 after SHA-256 key derivation from the configured
      // secret. This is an at-rest library boundary, not protection from a
      // compromised Worker runtime, D1 administrator, or leaked auth secret.
      encryptOAuthTokens: true,
      storeStateStrategy: "database",
      storeAccountCookie: false,
      accountLinking: { enabled: false },
    },
    session: {
      expiresIn: 60 * 60 * 24 * 7,
      updateAge: 60 * 60 * 24,
      cookieCache: { enabled: false },
    },
    rateLimit: {
      enabled: true,
      storage: "database",
      window: 60,
      max: 60,
      customRules: { "/sign-in/social": { window: 60, max: 10 } },
    },
    advanced: {
      useSecureCookies: env.AUTH_ENV === "production",
      cookiePrefix: cookiePrefix(env),
      defaultCookieAttributes: { httpOnly: true, sameSite: "lax", path: "/" },
      // In production the session cookie covers provably.fast's subdomains, so a challenge site
      // shows its visitor signed in and posts as them. Every such subdomain is this project's own.
      crossSubDomainCookies: env.AUTH_ENV === "production" && !privateResearch(env)
        ? { enabled: true, domain: "provably.fast" } : { enabled: false },
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
    },
  });
}
