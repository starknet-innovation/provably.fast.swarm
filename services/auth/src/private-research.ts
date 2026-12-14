import type { Env } from "./auth.ts";
import type { Site } from "./sites.ts";

// A partial deployment must never silently become the public service. Numeric
// GitHub subjects survive handle changes and are read from authenticated identities.
// PRIVATE_EMAIL_DOMAINS is optional: with it, an account that is not on the list is
// admitted when GitHub reports a verified address at one of the domains.
export function privateResearch(env: Env): { site: Site; subjects: Set<string>; domains: Set<string> } | null {
  if (env.PRIVATE_RESEARCH === undefined && env.PRIVATE_SITE_JSON === undefined
      && env.PRIVATE_GITHUB_SUBJECTS === undefined && env.PRIVATE_EMAIL_DOMAINS === undefined) return null;
  try {
    if (env.PRIVATE_RESEARCH !== "1") throw new Error();
    const subjects: unknown = JSON.parse(env.PRIVATE_GITHUB_SUBJECTS ?? "");
    const domains: unknown = env.PRIVATE_EMAIL_DOMAINS === undefined ? [] : JSON.parse(env.PRIVATE_EMAIL_DOMAINS);
    if (!Array.isArray(domains) || domains.length > 10
        || (env.PRIVATE_EMAIL_DOMAINS !== undefined && domains.length < 1)
        || domains.some((name) => typeof name !== "string" || name.length > 253
          || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(name))
        || new Set(domains).size !== domains.length) {
      throw new Error();
    }
    const site = JSON.parse(env.PRIVATE_SITE_JSON ?? "");
    if (!Array.isArray(subjects) || subjects.length < 1 || subjects.length > 250
        || subjects.some((id) => typeof id !== "string" || !/^[1-9][0-9]{0,15}$/.test(id)
          || !Number.isSafeInteger(Number(id)))
        || new Set(subjects).size !== subjects.length
        || !site || Object.keys(site).sort().join(",") !== "campaign_id,site,title,topic"
        || typeof site.campaign_id !== "string" || !/^[a-z0-9][a-z0-9-]{0,79}$/.test(site.campaign_id)
        || typeof site.site !== "string" || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(site.site)
        || !["MATHEMATICS", "TARGET_RESEARCH", "PLATFORM", null].includes(site.topic)
        || typeof site.title !== "string" || !site.title.trim() || site.title.length > 160
        || ["provably.fast", "starks.provably.fast", "stwo.provably.fast", "postquantum.provably.fast"].includes(site.site)) {
      throw new Error();
    }
    return { subjects: new Set(subjects), domains: new Set(domains as string[]), site: { campaignId: site.campaign_id,
      origin: `https://${site.site}`, topic: site.topic, title: site.title } };
  } catch {
    throw new Error("PRIVATE_RESEARCH_CONFIGURATION_INVALID");
  }
}

// The list alone. Sign-in and every later check use privateSubjectAdmitted, which
// also honours an admission by email domain.
export function privateSubjectAllowed(env: Env, subject: string): boolean {
  const config = privateResearch(env);
  return config === null || config.subjects.has(subject);
}

// The domain of the first verified address at a configured domain, from GitHub's
// /user/emails. GitHub verifies an address once and never again, so an address that
// has since been closed still counts: removal is by a REVOKED row.
export function verifiedMemberDomain(env: Env, emails: unknown): string | null {
  const config = privateResearch(env);
  if (!config || config.domains.size === 0 || !Array.isArray(emails)) return null;
  for (const entry of emails as { email?: unknown; verified?: unknown }[]) {
    if (!entry || entry.verified !== true || typeof entry.email !== "string") continue;
    const at = entry.email.lastIndexOf("@");
    const domain = at > 0 ? entry.email.slice(at + 1).toLowerCase() : "";
    if (config.domains.has(domain)) return domain;
  }
  return null;
}

// Records an admission by domain. A REVOKED row is left as it is, so a removed
// account is not let back in by signing in again. Only the domain is stored.
export async function admitByDomain(env: Env, subject: string, domain: string): Promise<boolean> {
  try {
    await env.DB.prepare(
      "INSERT INTO private_member (subject, domain, state, admitted_at) VALUES (?, ?, 'ADMITTED', ?) " +
      "ON CONFLICT(subject) DO UPDATE SET domain = excluded.domain, admitted_at = excluded.admitted_at " +
      "WHERE private_member.state = 'ADMITTED'",
    ).bind(subject, domain, Date.now()).run();
  } catch {
    return false;
  }
  return privateSubjectAdmitted(env, subject);
}

// On the list, or admitted by a domain that is still configured. Fails closed.
export async function privateSubjectAdmitted(env: Env, subject: string): Promise<boolean> {
  const config = privateResearch(env);
  if (config === null || config.subjects.has(subject)) return true;
  if (config.domains.size === 0) return false;
  try {
    const row = await env.DB.prepare(
      "SELECT domain FROM private_member WHERE subject = ? AND state = 'ADMITTED'",
    ).bind(subject).first<{ domain: string }>();
    return !!row && config.domains.has(row.domain);
  } catch {
    return false;
  }
}

export function cookiePrefix(env: Env): string {
  return privateResearch(env) ? "pvfast-private" : "pvfast";
}
