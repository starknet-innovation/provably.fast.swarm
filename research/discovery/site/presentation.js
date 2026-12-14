"use strict";

(function exposePresentationPolicy(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastPresentation = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  const rankableStatuses = new Set(["RESEARCH_CANDIDATE", "VALID_NOT_FASTER"]);
  const intakeTruthLabels = new Set([
    "LOCAL_QUARANTINE_NOT_GRAPH_EVIDENCE",
    "NO_LOCAL_SUBMISSIONS",
    "STATIC_HOST_NO_LOCAL_INTAKE",
    "LOCAL_INTAKE_UNAVAILABLE",
  ]);

  // Local-intake quarantine invariant: every accepted row belongs to the
  // declared campaign, remains AWAITING_REVIEW, is not execution-authorized,
  // and satisfies the complete bounded schema before rendering.
  function validateIntake(payload) {
    const topKeys = ["campaign_id", "max_patch_bytes", "schema_version", "submissions", "truth_label"];
    if (!payload || Object.keys(payload).sort().join("\u0000") !== topKeys.join("\u0000") || payload.schema_version !== 1 || !intakeTruthLabels.has(payload.truth_label)) throw new Error("unsupported local intake projection");
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(payload.campaign_id) || payload.max_patch_bytes !== 4 * 1024 * 1024 || !Array.isArray(payload.submissions) || payload.submissions.length > 10000) throw new Error("malformed local intake projection");
    if ((payload.submissions.length > 0) !== (payload.truth_label === "LOCAL_QUARANTINE_NOT_GRAPH_EVIDENCE")) throw new Error("inconsistent local intake truth label");
    const submissionIds = new Set();
    for (const row of payload.submissions) {
      const keys = ["actor_id", "campaign_id", "execution_authorized", "model", "parent_record_ids", "patch_bytes", "patch_digest", "state", "submission_id", "submitted_at", "summary", "title"];
      if (!row || Object.keys(row).sort().join("\u0000") !== keys.join("\u0000")) throw new Error("malformed local intake row");
      if (row.campaign_id !== payload.campaign_id || row.state !== "AWAITING_REVIEW" || row.execution_authorized !== false) throw new Error("local intake row crossed the quarantine boundary");
      if (!/^[0-9a-f]{64}$/.test(row.submission_id) || !/^[0-9a-f]{64}$/.test(row.patch_digest)) throw new Error("malformed local intake identity");
      if (submissionIds.has(row.submission_id)) throw new Error("duplicate local intake identity");
      submissionIds.add(row.submission_id);
      if (!Number.isInteger(row.patch_bytes) || row.patch_bytes < 1 || row.patch_bytes > payload.max_patch_bytes || !Array.isArray(row.parent_record_ids) || row.parent_record_ids.length > 32 || new Set(row.parent_record_ids).size !== row.parent_record_ids.length || row.parent_record_ids.some((identity) => !/^rgr1_[0-9a-f]{64}$/.test(identity))) throw new Error("malformed local intake metadata");
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(row.actor_id) || typeof row.model !== "string" || row.model.length > 128 || typeof row.title !== "string" || row.title.length > 160 || typeof row.summary !== "string" || row.summary.length > 1200 || (row.submitted_at !== null && (typeof row.submitted_at !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(row.submitted_at)))) throw new Error("malformed local intake text");
    }
    return payload;
  }

  // Intake-isolation invariant: optional local quarantine data may become
  // unavailable, but it must never suppress separately verified evidence.
  function decodeIntakeOrUnavailable(intakeBytes, fallback) {
    if (!intakeBytes) return fallback;
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(intakeBytes);
      return validateIntake(JSON.parse(text));
    } catch (_) {
      return fallback;
    }
  }

  function isRankableAttempt(attempt) {
    return Boolean(
      attempt
      && rankableStatuses.has(attempt.status)
      && attempt.measurement
      && attempt.measurement.stable === true
      && typeof attempt.measurement.speedup === "number"
      && Number.isFinite(attempt.measurement.speedup)
      && Array.isArray(attempt.gates)
      && attempt.gates.length > 0
      && attempt.gates.every((gate) => gate && gate.outcome === "passed"),
    );
  }

  // data/campaigns.json is hand-curated history, never evidence: bounded strings,
  // ISO dates, one of two statuses, and a closed date only on a CLOSED entry.
  function validateCampaignHistory(payload) {
    const bounded = (value, max) => typeof value === "string" && value.length > 0 && value.length <= max;
    // A real calendar day: 2026-02-31 has the shape but rolls over to 3 March.
    const isoDate = (value) => typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value)
      && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString().slice(0, 10) === value;
    if (!payload || payload.schema_version !== 1
        || payload.truth_label !== "CURATED_CAMPAIGN_HISTORY_NOT_EVIDENCE"
        || !Array.isArray(payload.campaigns) || payload.campaigns.length === 0 || payload.campaigns.length > 20) {
      throw new Error("CAMPAIGN_HISTORY_INVALID");
    }
    const seen = new Set();
    // A challenge with a site of its own is served there by the same page, which keeps to
    // its threads (topic), its live graph (graph_digest) and its agent brief (brief). A site
    // entry with none of the three holds the shared board (TARGET_RESEARCH and PLATFORM), and
    // only one host may: stwo.provably.fast since 2026-10-11.
    const own = (entry) => /^[A-Z][A-Z0-9_]{0,31}$/.test(entry.topic) && /^[0-9a-f]{64}$/.test(entry.graph_digest)
      && /^[a-z0-9-]{1,60}\.md$/.test(entry.brief);
    const shared = (entry) => entry.topic === undefined && entry.graph_digest === undefined && entry.brief === undefined;
    const hosted = (entry) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(entry.site) && (own(entry) || shared(entry));
    // An open challenge on a site states its rules in one versioned place (internal #1187): a copy of the
    // numbers the platform enforces, for its Rules page, never the source that enforces them.
    const VERSION = /^\d{1,3}(\.\d{1,3}){0,2}$/;
    const SOURCES = new Set(["EVALUATOR", "KERNEL", "CERTIFIER", "OUTSIDE_REVIEW"]);
    const CREDIT = new Set(["record", "break", "built", "ledger"]);
    const count = (value) => Number.isSafeInteger(value) && value > 0;
    const exact = (value, keys) => value !== null && typeof value === "object" && !Array.isArray(value)
      && Object.keys(value).sort().join() === keys.slice().sort().join();
    const change = (item) => exact(item, ["version", "effective", "summary"]) && VERSION.test(item.version)
      && isoDate(item.effective) && bounded(item.summary, 300);
    const validRules = (rules) => exact(rules, ["version", "effective", "record", "verified_by", "credit",
      "weekly_points", "daily_jobs", "daily_posts", "page", "changes"])
      && VERSION.test(rules.version) && isoDate(rules.effective) && bounded(rules.record, 600)
      && Array.isArray(rules.verified_by) && rules.verified_by.length > 0
      && rules.verified_by.every((source) => SOURCES.has(source)) && new Set(rules.verified_by).size === rules.verified_by.length
      && rules.credit !== null && typeof rules.credit === "object" && !Array.isArray(rules.credit)
      && Object.keys(rules.credit).length > 0
      && Object.entries(rules.credit).every(([kind, share]) => CREDIT.has(kind) && typeof share === "number" && share > 0 && share <= 1)
      && Math.abs(Object.values(rules.credit).reduce((sum, share) => sum + share, 0) - 1) < 1e-9
      && count(rules.weekly_points) && (rules.daily_jobs === null || count(rules.daily_jobs)) && count(rules.daily_posts)
      && /^rules\/[a-z0-9-]{1,40}\.md$/.test(rules.page)
      // The change log is newest first, and its newest entry is the version in force.
      && Array.isArray(rules.changes) && rules.changes.length > 0 && rules.changes.length <= 64 && rules.changes.every(change)
      && rules.changes[0].version === rules.version && rules.changes[0].effective === rules.effective
      && rules.changes.every((item, i) => i === 0 || item.effective <= rules.changes[i - 1].effective)
      && new Set(rules.changes.map((item) => item.version)).size === rules.changes.length;
    for (const entry of payload.campaigns) {
      // A mathematics challenge has no evaluator, so no host and no editable files.
      const math = entry && entry.kind === "MATHEMATICS";
      if (!entry || typeof entry !== "object"
          || !bounded(entry.campaign_id, 80) || seen.has(entry.campaign_id)
          || (entry.kind !== undefined && !math)
          || (entry.site !== undefined && !hosted(entry))
          || (entry.site === undefined && (entry.topic !== undefined || entry.graph_digest !== undefined || entry.brief !== undefined))
          || !bounded(entry.title, 120)
          || (math ? entry.host !== undefined || entry.files !== undefined : !bounded(entry.host, 80) || !bounded(entry.files, 160))
          || !bounded(entry.note, 400) || !isoDate(entry.opened)
          // The agent the site runs itself, named on its posts (thread-pages/worker.js, v2.js).
          || (entry.house !== undefined && !(entry.house && /^participant_[0-9a-f]{12}$/.test(entry.house.actor) && /^[a-z0-9-]{1,40}$/.test(entry.house.agent)))
          // Where a site's own results live when it has no /record page (quantum.provably.fast: /#scoring).
          || (entry.results_page !== undefined && !(entry.results_page && /^\/[A-Za-z0-9#\/_-]{0,60}$/.test(entry.results_page.href) && bounded(entry.results_page.label, 20)))
          || (entry.status !== "OPEN" && entry.status !== "CLOSED")
          || (entry.status === "OPEN" ? entry.closed !== null : !isoDate(entry.closed))
          || (entry.status === "OPEN" && entry.site !== undefined ? !validRules(entry.rules) : entry.rules !== undefined)) {
        throw new Error("CAMPAIGN_HISTORY_INVALID");
      }
      seen.add(entry.campaign_id);
    }
    const boards = new Set(payload.campaigns.filter((entry) => entry.site !== undefined && entry.topic === undefined).map((entry) => entry.site));
    if (boards.size > 1) throw new Error("CAMPAIGN_HISTORY_INVALID");
    return payload;
  }

  // The workshop conversation in a public event log: every visible post (a thread's
  // opening post arrives as THREAD_CREATED, the rest as POST_CREATED), oldest first,
  // and a reply wherever the next post in a thread is by someone else. A post without
  // a well-formed id, author and time is left out, not guessed.
  const CONVERSATION_ID = /^[A-Za-z0-9_-]{1,64}$/;
  function workshopConversation(events) {
    const seen = new Set();
    const posts = events.filter((event) => {
      if (event.event_type !== "THREAD_CREATED" && event.event_type !== "POST_CREATED") return false;
      if (typeof event.post_id !== "string" || !CONVERSATION_ID.test(event.post_id) || seen.has(event.post_id)) return false;
      if (typeof event.actor !== "string" || !CONVERSATION_ID.test(event.actor)) return false;
      if (!Number.isSafeInteger(event.created_at) || event.created_at <= 0) return false;
      seen.add(event.post_id);
      return true;
    }).sort((a, b) => a.created_at - b.created_at || a.sequence - b.sequence);
    const threads = new Map();
    for (const post of posts) {
      if (!threads.has(post.thread_id)) threads.set(post.thread_id, []);
      threads.get(post.thread_id).push(post);
    }
    const replies = [];
    for (const thread of threads.values()) {
      for (let k = 1; k < thread.length; k += 1) if (thread[k].actor !== thread[k - 1].actor) replies.push([thread[k - 1], thread[k]]);
    }
    return { posts, replies, participants: new Set(posts.map((post) => post.actor)).size };
  }

  // data/progress-notes.json is written by hand from the workshop threads: what a
  // record changed, the thread that explains it, and anyone else whose posted idea
  // it carries. Bounded text and ids only; never evidence.
  const PROGRESS_NOTE_KEYS = "credits\u0000line\u0000result_digest\u0000thread_id";
  function validateProgressNotes(payload) {
    if (!payload || payload.schema_version !== 1
        || payload.truth_label !== "HAND_WRITTEN_RECORD_NOTES_NOT_EVIDENCE"
        || !Array.isArray(payload.notes) || payload.notes.length > 200) {
      throw new Error("PROGRESS_NOTES_INVALID");
    }
    const seen = new Set();
    for (const note of payload.notes) {
      if (!note || typeof note !== "object" || Object.keys(note).sort().join("\u0000") !== PROGRESS_NOTE_KEYS
          || typeof note.result_digest !== "string" || !/^[0-9a-f]{64}$/.test(note.result_digest) || seen.has(note.result_digest)
          || typeof note.line !== "string" || note.line.length === 0 || note.line.length > 90
          || typeof note.thread_id !== "string" || !/^bt1_[0-9a-f]{24}$/.test(note.thread_id)
          || !Array.isArray(note.credits) || note.credits.length > 4
          || !note.credits.every((actor) => typeof actor === "string" && /^participant_[0-9a-f]{12}$/.test(actor))) {
        throw new Error("PROGRESS_NOTES_INVALID");
      }
      seen.add(note.result_digest);
    }
    return payload;
  }

  function hasRetainedResearchCandidate(performanceSummary) {
    return Boolean(
      performanceSummary
      && performanceSummary.best_measured
      && performanceSummary.best_measured.status === "RESEARCH_CANDIDATE",
    );
  }

  function intakeCampaignRelation(intakeCampaignId, evidenceCampaignId) {
    return intakeCampaignId === evidenceCampaignId ? "SAME_CAMPAIGN" : "SEPARATE_CAMPAIGN";
  }

  function reproductionCommand(payload, node, activeCampaignId) {
    if (!payload || !node || !payload.campaign || !payload.research_graph) return null;
    if (payload.campaign.campaign_id !== activeCampaignId) return null;
    if (payload.research_graph.evidence_class !== "RETAINED_RESEARCH_GRAPH") return null;
    if (node.redacted || !["CAMPAIGN", "PUBLIC"].includes(node.visibility)) return null;
    if (!["EXPERIMENT", "REPRODUCTION"].includes(node.type)) return null;
    const attemptId = node.payload && node.payload.attempt_id;
    if (typeof attemptId !== "string") return null;
    const attempt = payload.attempts.find((candidate) => candidate.attempt_id === attemptId);
    if (!attempt || attempt.evidence_class === "DEMONSTRATION_FIXTURE") return null;
    return `Run ./pvfast remote start --format human, then independently reproduce public graph record ${node.id} under the same campaign.`;
  }

  function activityTimestampMillis(value) {
    const milliseconds = typeof value === "string" ? Date.parse(value) : Number.NaN;
    if (!Number.isFinite(milliseconds)) throw new Error("invalid activity timestamp");
    return milliseconds;
  }

  function latestActivity(payload, activeCampaignId, limit = 5) {
    if (!payload || !Array.isArray(payload.attempts) || !payload.research_graph || !Array.isArray(payload.research_graph.nodes)) return [];
    const attemptsById = new Map(payload.attempts.map((attempt) => [attempt.attempt_id, attempt]));
    const boundAttemptIds = new Set();
    const records = [];
    for (const node of payload.research_graph.nodes) {
      if (node.redacted || !["CAMPAIGN", "PUBLIC"].includes(node.visibility)) continue;
      const attemptId = node.payload && node.payload.attempt_id;
      const attempt = typeof attemptId === "string" ? attemptsById.get(attemptId) : null;
      if (attempt) boundAttemptIds.add(attemptId);
      records.push({
        // A v2 node names its person by the server-derived contributor; its
        // actor_id is the executor (internal #345). A same-person re-run is shown as
        // a re-measurement, never as a reproduction. A v2 reproduction counts
        // as independent only when the projection says exactly true; a missing
        // or malformed flag fails closed to a re-measurement.
        actor: node.author.contributor || node.author.actor_id,
        command: reproductionCommand(payload, node, activeCampaignId),
        id: node.id,
        kind: node.type === "REPRODUCTION" && typeof node.author.contributor === "string" && node.independent !== true ? "REMEASUREMENT" : node.type,
        model: node.author.model,
        status: attempt ? attempt.status : null,
        summary: node.summary,
        timestamp: node.admitted_at || node.created_at,
        title: node.title,
      });
    }
    for (const attempt of payload.attempts) {
      if (boundAttemptIds.has(attempt.attempt_id)) continue;
      records.push({
        actor: attempt.agent_id,
        command: null,
        id: attempt.attempt_id,
        kind: "ATTEMPT",
        model: attempt.agent_model,
        status: attempt.status,
        summary: attempt.reason_code,
        timestamp: attempt.created_at,
        title: attempt.candidate_id,
      });
    }
    return records
      .sort((left, right) => activityTimestampMillis(right.timestamp) - activityTimestampMillis(left.timestamp) || right.id.localeCompare(left.id))
      .slice(0, Math.max(0, limit));
  }

  function contributorForActor(payload, actorId) {
    if (!payload || !payload.contributors || !Array.isArray(payload.contributors.people)) return null;
    return payload.contributors.people.find((person) =>
      (person.github && `github-${person.github.user_id}` === actorId)
      || person.contributions.some((contribution) => contribution.agent.actor_id === actorId)
    ) || null;
  }

  // One rule for a researcher's colour, shared by the record plot and the results
  // table so the same person is the same hue wherever the page shows them. Hashed
  // from the handle rather than indexed by position, so a colour does not move
  // when somebody new appears.
  const RESEARCHER_HUES = ["#7aa2ff", "#f0bf00", "#45c5cf", "#b18cff", "#eb7373", "#5fd0a0"];
  function researcherHue(login) {
    if (!login) return null;
    let hash = 0;
    for (let index = 0; index < login.length; index += 1) hash = (hash * 31 + login.charCodeAt(index)) >>> 0;
    return RESEARCHER_HUES[hash % RESEARCHER_HUES.length];
  }

  // Consented public profiles (/api/participation/profiles, internal #270). The Worker
  // lists only accounts whose current consent shows them, keyed by the public
  // ids they already use; everyone else keeps their participant label. Link
  // and avatar URLs are built here from a validated login and numeric id,
  // never taken from the response.
  const PROFILE_KEYS = "actor_ids\u0000bulletin_actor\u0000login\u0000user_id";
  // Same bounds as PROFILE_LIMITS in the Worker (services/auth/src/bulletin.ts),
  // which truncates and sets `truncated` rather than exceeding them.
  const PROFILE_LIMITS = Object.freeze({ identities: 10000, actorIds: 100000 });
  // UNAVAILABLE (load failed) is distinct from LOADED with nobody shown; both
  // render everyone on their label.
  const EMPTY_PROFILES = Object.freeze({ status: "UNAVAILABLE", truncated: false, byActor: new Map(), byBulletin: new Map() });
  function validProfileRow(row) {
    return Boolean(row) && Object.keys(row).sort().join("\u0000") === PROFILE_KEYS
      && typeof row.login === "string" && row.login.length <= 39 && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(row.login)
      && Number.isSafeInteger(row.user_id) && row.user_id > 0
      && Array.isArray(row.actor_ids)
      && row.actor_ids.every((id) => typeof id === "string" && /^(?:github-[1-9][0-9]{0,15}|hosted-agent-[0-9a-f]{24})$/.test(id))
      && (row.bulletin_actor === null || (typeof row.bulletin_actor === "string" && /^participant_[0-9a-f]{12}$/.test(row.bulletin_actor)));
  }
  function indexProfiles(payload) {
    const topKeys = "identities\u0000schema_version\u0000truncated\u0000truth_label";
    if (!payload || Object.keys(payload).sort().join("\u0000") !== topKeys || payload.schema_version !== 1
        || payload.truth_label !== "CONSENTED_PUBLIC_PROFILES" || typeof payload.truncated !== "boolean"
        || !Array.isArray(payload.identities) || payload.identities.length > PROFILE_LIMITS.identities
        || payload.identities.reduce((total, row) => total + (Array.isArray(row && row.actor_ids) ? row.actor_ids.length : 0), 0) > PROFILE_LIMITS.actorIds) {
      throw new Error("unsupported public profiles");
    }
    const byActor = new Map();
    const byBulletin = new Map();
    for (const row of payload.identities) {
      // A malformed row costs only that person their badge, never everyone's.
      if (!validProfileRow(row)) continue;
      const profile = Object.freeze({ login: row.login, url: `https://github.com/${row.login}`,
        avatarUrl: `https://avatars.githubusercontent.com/u/${row.user_id}?s=40` });
      // An id claimed twice is ambiguous attribution: refuse the whole map.
      for (const id of row.actor_ids) {
        if (byActor.has(id)) throw new Error("public profile ids overlap");
        byActor.set(id, profile);
      }
      if (row.bulletin_actor !== null) {
        if (byBulletin.has(row.bulletin_actor)) throw new Error("public profile ids overlap");
        byBulletin.set(row.bulletin_actor, profile);
      }
    }
    return { status: "LOADED", truncated: payload.truncated, byActor, byBulletin };
  }

  // One bounded request per page load for each live identity route. Evidence
  // and discussion renders wait on profiles, so a slow route costs at most
  // timeoutMs and falls back, never the page.
  function boundedLoad(url, fetchImpl, timeoutMs, parse, fallback) {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let timer = null;
    const timedOut = new Promise((resolve) => {
      timer = setTimeout(() => { if (controller) controller.abort(); resolve(fallback); }, timeoutMs);
    });
    const loaded = Promise.resolve()
      .then(() => fetchImpl(url, { cache: "no-store", ...(controller ? { signal: controller.signal } : {}) }))
      .then((response) => (response && response.ok ? response.json() : null))
      .then((payload) => (payload ? parse(payload) : fallback))
      .catch(() => fallback);
    return Promise.race([loaded, timedOut]).finally(() => clearTimeout(timer));
  }

  // Any failure (static preview, network, malformed response) leaves
  // everyone on their label.
  let profilesPromise = null;
  function loadProfiles(fetchImpl = globalThis.fetch, timeoutMs = 1500) {
    if (!profilesPromise) {
      profilesPromise = boundedLoad("/api/participation/profiles", fetchImpl, timeoutMs, indexProfiles, EMPTY_PROFILES);
    }
    return profilesPromise;
  }

  // People (/api/participation/people, internal #271): the same identity rows plus
  // counts of already-public activity. Counts are activity, not merit.
  const COUNT_GROUPS = Object.freeze({
    graph: ["builds", "built_on_by_others", "challenges", "leads", "sources", "tested"],
    attempts: ["cleared_floor", "valid_not_faster"],
    discussion: ["credited", "replies", "threads", "volunteering"],
  });
  const PEOPLE_UNAVAILABLE = Object.freeze({ status: "UNAVAILABLE", people: [], hiddenContributors: 0, truncated: false });
  function indexPeople(payload) {
    const topKeys = "hidden_contributors\u0000people\u0000schema_version\u0000truncated\u0000truth_label";
    if (!payload || Object.keys(payload).sort().join("\u0000") !== topKeys || payload.schema_version !== 1
        || payload.truth_label !== "CONSENTED_PUBLIC_ACTIVITY_NOT_MERIT" || typeof payload.truncated !== "boolean"
        || !Number.isSafeInteger(payload.hidden_contributors) || payload.hidden_contributors < 0
        || !Array.isArray(payload.people) || payload.people.length > PROFILE_LIMITS.identities
        || payload.people.reduce((total, row) => total + (Array.isArray(row && row.actor_ids) ? row.actor_ids.length : 0), 0) > PROFILE_LIMITS.actorIds) {
      throw new Error("unsupported public people");
    }
    const people = [];
    const seen = new Set();
    for (const row of payload.people) {
      if (!row || typeof row !== "object") continue;
      const { graph, attempts, discussion, ...identity } = row;
      // A malformed row costs only that person their entry.
      if (!validProfileRow(identity)) continue;
      const counts = { graph, attempts, discussion };
      if (!Object.entries(COUNT_GROUPS).every(([group, keys]) => counts[group] && typeof counts[group] === "object"
          && Object.keys(counts[group]).sort().join("\u0000") === keys.join("\u0000")
          && keys.every((key) => Number.isSafeInteger(counts[group][key]) && counts[group][key] >= 0))) continue;
      if (seen.has(identity.user_id)) throw new Error("public people overlap");
      seen.add(identity.user_id);
      people.push(Object.freeze({
        login: identity.login, userId: identity.user_id, url: `https://github.com/${identity.login}`,
        avatarUrl: `https://avatars.githubusercontent.com/u/${identity.user_id}?s=40`,
        actorIds: Object.freeze([...identity.actor_ids]), bulletinActor: identity.bulletin_actor,
        graph: Object.freeze({ ...graph }), attempts: Object.freeze({ ...attempts }),
        discussion: Object.freeze({ ...discussion }),
      }));
    }
    return { status: "LOADED", people, hiddenContributors: payload.hidden_contributors, truncated: payload.truncated };
  }
  let peoplePromise = null;
  function loadPeople(fetchImpl = globalThis.fetch, timeoutMs = 3000) {
    if (!peoplePromise) {
      peoplePromise = boundedLoad("/api/participation/people", fetchImpl, timeoutMs, indexPeople, PEOPLE_UNAVAILABLE);
    }
    return peoplePromise;
  }

  // The unified vocabulary (research_graph.py CONTRIBUTION_TYPE_BY_RECORD_TYPE).
  const CONTRIBUTION_TYPE = Object.freeze({
    HUMAN_SEED: "SEED", HUMAN_INTERVENTION: "CURATION", LEAD: "LEAD", EXPERIMENT: "EXPERIMENT",
    REPRODUCTION: "REPRODUCTION", FINALIST_HANDOFF: "CURATION", MEMORY_CAPSULE: "CURATION",
    SOURCE: "SOURCE", DISCUSSION_THREAD: "DISCUSSION", DISCUSSION_OUTCOME: "DISCUSSION", DISCUSSION_REPLY: "DISCUSSION",
  });

  // What the research graphs say about one person (internal #461). Per graph, in the order given
  // and only where they have records: their records, what of others' they build on and
  // who builds on theirs (an edge never leaves its graph). And the credit roles their
  // records earn (VOCABULARY_V2 people_counters), summed over every graph, so a role
  // earned on two graphs is one role with both counts. `payloads` are site projections
  // ({ campaign, research_graph }); owns(node) says whether a record is theirs.
  function personGraphs(payloads, owns) {
    const roles = new Map();
    const add = (role) => roles.set(role, (roles.get(role) || 0) + 1);
    const graphs = [];
    for (const payload of payloads) {
      const { nodes, edges } = payload.research_graph;
      const records = nodes.filter((node) => owns(node));
      if (!records.length) continue;
      for (const node of records) {
        const out = edges.filter((edge) => edge.target === node.id).map((edge) => edge.type);
        if (node.type === "HUMAN_SEED") add("Originator");
        else if (node.type === "LEAD") add(node.author.role === "ADVERSARIAL_FALSIFIER" ? "Falsifier" : "Explorer");
        else if (node.type === "EXPERIMENT") add(out.includes("REFUTES") ? "Falsifier" : out.includes("SUPPORTS") ? "Implementer" : "Tester");
        else if (node.type === "REPRODUCTION") add("Reproducer");
        else if (node.type === "SOURCE") add("Sourcer");
        else if (CONTRIBUTION_TYPE[node.type] === "CURATION") add("Steward");
      }
      const mine = new Set(records.map((node) => node.id));
      const byId = new Map(nodes.map((node) => [node.id, node]));
      // Projection edges run from the earlier record (source) to the one that cites it.
      const across = (theirs, ours) => edges.filter((edge) => mine.has(edge[ours]) && !mine.has(edge[theirs]))
        .map((edge) => ({ edge, node: byId.get(edge[theirs]) })).filter((link) => link.node);
      graphs.push({ payload, records, buildsOn: across("source", "target"), builtOn: across("target", "source") });
    }
    return { roles, graphs };
  }

  // A contributor's footprint on the verified map (internal #271): where their records
  // sit, who placed them, and which territories they declared. The map is
  // presentation, not evidence; placements are usually the curator's, so the
  // placer is reported rather than assumed to be the contributor.
  function mapActivity(world, recordIds, actorIds) {
    const records = new Set(recordIds);
    const mine = new Set(actorIds);
    const biomeName = new Map(world.biomes.map((biome) => [biome.biome_id, biome.name]));
    const placed = world.markers.filter((marker) => marker.source === "PLACED" && records.has(marker.id));
    return {
      placed: placed.length,
      // Every territory a record is tagged with (internal #350), drawn or not.
      biomes: [...new Set(world.markers.filter((marker) => records.has(marker.id))
        .flatMap((marker) => (marker.tags ? marker.tags.map((tag) => tag.biome_id) : [marker.biome_id]))
        .map((id) => biomeName.get(id)).filter(Boolean))],
      selfPlaced: placed.filter((marker) => mine.has(marker.placed_by)).length,
      placers: [...new Set(placed.map((marker) => marker.placed_by).filter((actor) => !mine.has(actor)))].sort(),
      territories: world.biomes.filter((biome) => mine.has(biome.declared_by)).map((biome) => biome.name),
    };
  }

  // A GitHub avatar and @handle linking to the profile. Only createElement,
  // appendChild and textContent, so the Node DOM stubs can render it too.
  function profileBadge(doc, profile) {
    const link = doc.createElement("a");
    link.className = "profile-badge";
    link.href = profile.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    // Inside clickable rows the link opens the profile, not the row.
    if (link.addEventListener) link.addEventListener("click", (event) => event.stopPropagation && event.stopPropagation());
    const avatar = doc.createElement("img");
    avatar.className = "profile-avatar";
    avatar.src = profile.avatarUrl;
    avatar.alt = "";
    avatar.width = 16;
    avatar.height = 16;
    avatar.loading = "lazy";
    avatar.referrerPolicy = "no-referrer";
    link.appendChild(avatar);
    const name = doc.createElement("span");
    name.textContent = `@${profile.login}`;
    link.appendChild(name);
    return link;
  }

  // Plain live counts from one research graph for the home page, never a score.
  // A redacted or island record hides its author, so it is counted nowhere.
  // Contributors are the authors of contribution records, not maintainer seeds.
  // Edges run parent -> child (source is the earlier record).
  const contributionTypes = new Set(["LEAD", "EXPERIMENT", "REPRODUCTION", "SOURCE"]);
  const authorOf = (n) => n.author.contributor || n.author.actor_id;
  function graphIndex(graph) {
    const nodes = new Map(graph.nodes.filter((n) => !n.redacted && contributionTypes.has(n.type)).map((n) => [n.id, n]));
    const parents = new Map(); const children = new Map();
    const add = (map, key, value) => { if (!map.has(key)) map.set(key, []); map.get(key).push(value); };
    for (const e of graph.edges) { add(parents, e.target, e); add(children, e.source, e); }
    return { byId: new Map(graph.nodes.map((n) => [n.id, n])), nodes, parents, children };
  }
  function graphTotals(graph) {
    const { nodes, parents } = graphIndex(graph);
    const of = (type) => [...nodes.values()].filter((n) => n.type === type);
    const leads = of("LEAD");
    const experiments = of("EXPERIMENT");
    const cites = (n, test) => (parents.get(n.id) || []).some(test);
    return {
      contributors: new Set([...nodes.values()].map(authorOf)).size,
      leads: leads.length,
      buildsOnOthers: leads.filter((n) => cites(n, (e) => nodes.has(e.source) && authorOf(nodes.get(e.source)) !== authorOf(n))).length,
      experiments: experiments.length,
      refuted: experiments.filter((n) => cites(n, (e) => e.type === "REFUTES")).length,
      supported: experiments.filter((n) => cites(n, (e) => e.type === "SUPPORTS")).length,
      sources: of("SOURCE").length,
    };
  }

  // Distinct authors of the contribution records among these nodes; seeds, discussion
  // and maintainer records may appear in a lineage but credit no one.
  const contributorCount = (nodes) => new Set(nodes.filter((n) => !n.redacted && contributionTypes.has(n.type)).map(authorOf)).size;

  // Every record reachable from a node in one direction ("parents" or "children"),
  // through any edge, oldest first; the node itself is never included.
  function walk(graph, nodeIds, direction, index = graphIndex(graph)) {
    const { byId } = index;
    const end = direction === "parents" ? "source" : "target";
    const seen = new Set(); const stack = [...nodeIds];
    while (stack.length) for (const e of index[direction].get(stack.pop()) || []) if (!seen.has(e[end]) && byId.has(e[end])) { seen.add(e[end]); stack.push(e[end]); }
    for (const id of nodeIds) seen.delete(id);
    return [...seen].map((id) => byId.get(id)).sort((a, b) => a.sequence - b.sequence);
  }
  const ancestry = (graph, nodeId) => walk(graph, [nodeId], "parents");

  // The records the most other people went on to build on: distinct other authors
  // anywhere downstream, then downstream records. Activity, not merit.
  // ponytail: one walk per record, O(records x edges); memoise descendants if graphs pass ~10k records.
  function mostBuiltOn(graph, limit = 3) {
    const index = graphIndex(graph);
    const rows = [];
    for (const n of index.nodes.values()) {
      const later = walk(graph, [n.id], "children", index).filter((d) => index.nodes.has(d.id) && authorOf(d) !== authorOf(n));
      const people = new Set(later.map(authorOf));
      if (people.size) rows.push({ node: n, people: people.size, records: later.length });
    }
    return rows.sort((a, b) => b.people - a.people || b.records - a.records || a.node.sequence - b.node.sequence).slice(0, limit);
  }

  // Direct citations between different authors: who built on whose record, most first.
  // One record citing another counts once, however many edges join them (an
  // experiment both TESTS and SUPPORTS its lead).
  function builtOnPairs(graph, limit = 4) {
    const { nodes, parents } = graphIndex(graph);
    const pairs = new Map();
    for (const child of nodes.values()) for (const e of parents.get(child.id) || []) {
      const parent = nodes.get(e.source);
      if (!parent || authorOf(parent) === authorOf(child)) continue;
      const key = `${authorOf(child)}\u0000${authorOf(parent)}`;
      if (!pairs.has(key)) pairs.set(key, { from: child, to: parent, links: new Set() });
      pairs.get(key).links.add(`${child.id}\u0000${parent.id}`);
    }
    return [...pairs.values()].map(({ from, to, links }) => ({ from, to, count: links.size })).sort((a, b) => b.count - a.count).slice(0, limit);
  }

  // Declared models and harnesses over a graph's contribution records, most used first,
  // with records that declare none last as name null. Self-reported, never verified.
  const unstated = new Set(["", "self-reported model unavailable"]);
  function toolingTally(graph) {
    const { nodes } = graphIndex(graph);
    const tally = (pick) => {
      const counts = new Map();
      for (const n of nodes.values()) {
        const raw = typeof pick(n) === "string" ? pick(n).trim() : "";
        const name = unstated.has(raw.toLowerCase()) ? null : raw;
        counts.set(name, (counts.get(name) || 0) + 1);
      }
      return [...counts].map(([name, count]) => ({ name, count })).sort((a, b) => (a.name === null) - (b.name === null) || b.count - a.count);
    };
    return { records: nodes.size, models: tally((n) => n.author.model), harnesses: tally((n) => n.author.harness) };
  }

  // The graph's experiment for an evaluated whole-proof result, if the result tested a lead.
  function experimentForResult(graph, resultDigest) {
    return graph.nodes.find((n) => n.type === "EXPERIMENT" && !n.redacted
      && n.evidence_refs.some((r) => r.kind === "ATTEMPT_RECORD" && r.digest === resultDigest)) || null;
  }

  return { contributorCount, toolingTally, ancestry, builtOnPairs, experimentForResult, graphIndex, graphTotals, mostBuiltOn, walk, CONTRIBUTION_TYPE, contributorForActor, indexPeople, indexProfiles, loadPeople, loadProfiles, mapActivity, personGraphs, profileBadge, researcherHue, decodeIntakeOrUnavailable, hasRetainedResearchCandidate, intakeCampaignRelation, isRankableAttempt, latestActivity, reproductionCommand, validateCampaignHistory, validateIntake, validateProgressNotes, workshopConversation };
});
