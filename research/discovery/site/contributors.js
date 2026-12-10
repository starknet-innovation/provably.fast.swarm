"use strict";

(function exposeContributorValidator(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastContributors = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  const expectedContributorDigest = "687ac662561d6fec6f353f0f6240fad15d1a498c2a0330dcfe1f3e8ff180dc46";
  const assuranceLevels = new Set(["SELF_REPORTED", "GITHUB_VERIFIED"]);
  // v1 names, plus the unified v2 names ORIGINATOR and IMPLEMENTER (internal #345) and
  // SOURCER, who brought in a source (internal #348), and the discussion outcome roles
  // TESTER and HELPER (internal #349).
  const roles = new Set(["CONCEPTUALIZER", "EXPLORER", "OPTIMIZER", "ORIGINATOR", "IMPLEMENTER", "FALSIFIER", "REPRODUCER", "REVIEWER", "STEWARD", "SOURCER", "TESTER", "HELPER"]);
  const sha256Pattern = /^[0-9a-f]{64}$/;
  const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const sameKeys = (value, keys) => isObject(value) && JSON.stringify(Object.keys(value).sort()) === JSON.stringify(keys);

  async function sha256Hex(value) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("SHA-256 is unavailable in this browser");
    const digest = await globalThis.crypto.subtle.digest("SHA-256", value);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  async function verifyContributorBytes(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (await sha256Hex(view) !== expectedContributorDigest) throw new Error("contributor projection identity mismatch");
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(view));
    } catch (_error) {
      throw new Error("contributor projection is not canonical JSON");
    }
  }

  // Does the authenticated viewer's own account match the profile being viewed? Returns
  // false for an absent, malformed or non-matching account, so a signed-out or
  // substituted viewer can never reach another contributor's activity.
  function workshopSelfView(person, account) {
    if (!person || !account || typeof account !== "object") return false;
    if (!person.github || !Number.isInteger(person.github.user_id)) return false;
    const viewer = account.github_user_id;
    if (typeof viewer !== "string" && !Number.isInteger(viewer)) return false;
    return String(viewer) === String(person.github.user_id);
  }

  // Only participant-authored actions earn credit. Moderation, restoration and
  // maintainer outcome events carry a maintainer actor, and a released
  // volunteer lease is a withdrawal, not a contribution.
  const workshopEventLabels = Object.freeze({
    THREAD_CREATED: "Started a thread",
    POST_CREATED: "Replied",
    VOLUNTEERED: "Volunteered",
    THREAD_CLOSED: "Closed a thread",
  });

  function workshopActivityFor(pseudonym, events, threadTitles, limit = 20) {
    if (typeof pseudonym !== "string" || !Array.isArray(events)) return [];
    const titles = threadTitles instanceof Map ? threadTitles : new Map();
    return events
      .filter((event) => event && event.actor === pseudonym
        && Object.prototype.hasOwnProperty.call(workshopEventLabels, event.event_type))
      .sort((left, right) => right.sequence - left.sequence)
      .slice(0, limit)
      .map((event) => ({
        sequence: event.sequence,
        label: workshopEventLabels[event.event_type],
        thread_id: event.thread_id,
        title: titles.get(event.thread_id) || event.thread_id,
        created_at: event.created_at,
      }));
  }

  function validateContributors(payload, evidence) {
    const projectionKeys = ["campaign_id", "digest", "people", "schema_version", "truth_label"];
    if (!isObject(payload) || !sameKeys(payload, projectionKeys) || payload.schema_version !== 1 || payload.truth_label !== "EVIDENCE_LINKED_CONTRIBUTORS" || !sha256Pattern.test(payload.digest) || !Array.isArray(payload.people)) throw new Error("unsupported contributor projection");
    if (!evidence || !evidence.campaign || !evidence.research_graph || !Array.isArray(evidence.attempts)) throw new Error("contributor projection lacks validated evidence context");
    if (payload.campaign_id !== evidence.campaign.campaign_id) throw new Error("contributor projection campaign mismatch");
    const nodes = new Map(evidence.research_graph.nodes.map((node) => [node.id, node]));
    const attempts = new Map(evidence.attempts.map((attempt) => [attempt.attempt_id, attempt]));
    const contributorIds = new Set();
    const contributionIds = new Set();
    for (const person of payload.people) {
      const personKeys = ["assurance", "contributions", "contributor_id", "display_name", "git_credit_eligible", "github", "identity_digest", "latest_activity", "promoted_contributions", "research_contributions", "roles"];
      if (!sameKeys(person, personKeys) || typeof person.contributor_id !== "string" || contributorIds.has(person.contributor_id) || !sha256Pattern.test(person.identity_digest) || typeof person.display_name !== "string" || !assuranceLevels.has(person.assurance) || typeof person.git_credit_eligible !== "boolean" || !Array.isArray(person.roles) || !Array.isArray(person.contributions) || person.contributions.length === 0) throw new Error("malformed or duplicate contributor");
      if (person.github !== null && (!sameKeys(person.github, ["login", "url", "user_id"]) || typeof person.github.login !== "string" || !Number.isInteger(person.github.user_id) || person.github.user_id <= 0 || person.github.url !== `https://github.com/${person.github.login}`)) throw new Error("malformed contributor GitHub identity");
      if ((person.assurance === "GITHUB_VERIFIED" && person.github === null) || (person.git_credit_eligible && person.assurance !== "GITHUB_VERIFIED")) throw new Error("contributor assurance contradicts GitHub identity or credit eligibility");
      if (!Number.isInteger(person.research_contributions) || person.research_contributions !== person.contributions.length || !Number.isInteger(person.promoted_contributions) || person.promoted_contributions !== 0 || typeof person.latest_activity !== "string") throw new Error("contributor counts contradict retained research");
      const seenRoles = new Set();
      // Credit is contribution-scoped: only verified identities may carry it,
      // and the person summary must equal the OR of visible contributions.
      let hasGitCredit = false;
      let latestActivity = "";
      let latestActivityMillis = -1;
      for (const contribution of person.contributions) {
        const contributionKeys = ["agent", "attempt_id", "campaign_id", "contribution_id", "evidence_class", "evidence_digest", "git_credit_eligible", "patch_digest", "record_id", "role", "timestamp", "title", "truth_state", "upstream_disposition"];
        const timestampMillis = typeof contribution.timestamp === "string" ? Date.parse(contribution.timestamp) : Number.NaN;
        if (!sameKeys(contribution, contributionKeys) || !/^pfc1_[0-9a-f]{64}$/.test(contribution.contribution_id) || contributionIds.has(contribution.contribution_id) || !roles.has(contribution.role) || contribution.campaign_id !== evidence.campaign.campaign_id || typeof contribution.title !== "string" || typeof contribution.git_credit_eligible !== "boolean" || !Number.isFinite(timestampMillis) || !sha256Pattern.test(contribution.evidence_digest) || contribution.upstream_disposition !== "NOT_RECORDED") throw new Error("malformed contributor evidence");
        if (contribution.git_credit_eligible && person.assurance !== "GITHUB_VERIFIED") throw new Error("contributor evidence credit contradicts identity assurance");
        const node = nodes.get(contribution.record_id);
        if (!node || node.redacted || !["CAMPAIGN", "PUBLIC"].includes(node.visibility) || !sameKeys(contribution.agent, ["actor_id", "assurance", "model"]) || contribution.agent.assurance !== "SELF_REPORTED" || contribution.agent.actor_id !== node.author.actor_id || contribution.agent.model !== node.author.model) throw new Error("contributor attribution contradicts research graph");
        const attempt = contribution.attempt_id === null ? null : attempts.get(contribution.attempt_id);
        if (attempt === null) {
          if (contribution.patch_digest !== null || contribution.truth_state !== "RESEARCH_RECORD" || contribution.evidence_class !== evidence.research_graph.evidence_class || contribution.evidence_digest !== contribution.record_id.slice(5)) throw new Error("unmeasured contributor evidence contradicts graph");
        } else if (!attempt || contribution.patch_digest !== attempt.patch_digest || contribution.truth_state !== attempt.status || contribution.evidence_class !== attempt.evidence_class || contribution.evidence_digest !== attempt.record_digest) {
          throw new Error("measured contributor evidence contradicts attempt");
        }
        seenRoles.add(contribution.role);
        hasGitCredit ||= contribution.git_credit_eligible;
        contributionIds.add(contribution.contribution_id);
        if (timestampMillis > latestActivityMillis) {
          latestActivity = contribution.timestamp;
          latestActivityMillis = timestampMillis;
        }
      }
      if (JSON.stringify(person.roles) !== JSON.stringify([...seenRoles].sort()) || person.latest_activity !== latestActivity || person.git_credit_eligible !== hasGitCredit) throw new Error("contributor summary contradicts contributions");
      contributorIds.add(person.contributor_id);
    }
    return payload;
  }

  return { validateContributors, verifyContributorBytes,
    workshopActivityFor, workshopSelfView };
});
