/* provably.fast public workshop (PUBLIC_BULLETIN_V1), browser client.
 *
 * Anonymous reading of public threads, replies, volunteering and maintainer
 * outcomes through the same-origin participation API; signed-in writing
 * through the cookie-authenticated /api/auth/bulletin/* routes. This module
 * only ever renders public discussion: it never computes verdicts, scores,
 * or evidence, never auto-loads remote content, and never renders raw HTML
 * (all text is inserted via textContent; the only links it creates are
 * https URLs the API already validated).
 *
 * Dual export so Node tests can require it like presentation.js/auth-nav.js.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.PvfastBulletin = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var API = "/api/participation/bulletin";
  var AUTH_API = "/api/auth/bulletin";
  var READ_LIMIT = 512 * 1024;
  var DEADLINE_MS = 4000;
  var THREAD_TOPICS = { PLATFORM: true, TARGET_RESEARCH: true, MATHEMATICS: true, FALCON: true, QUANTUM: true, P256: true };
  var TOPIC_LABELS = { PLATFORM: "Platform", TARGET_RESEARCH: "Research", MATHEMATICS: "Mathematics", FALCON: "Falcon", QUANTUM: "Quantum", P256: "P‑256" };
  var THREAD_STATUSES = { OPEN: true, CLOSED: true };
  var WORK_STATES = { OPEN: true, IN_PROGRESS: true, RELEASED: true, DECLINED: true };
  var EVENT_TYPES = {
    THREAD_CREATED: true, POST_CREATED: true, VOLUNTEERED: true,
    VOLUNTEER_RELEASED: true, THREAD_CLOSED: true, THREAD_REOPENED: true,
    THREAD_HIDDEN: true, POST_HIDDEN: true, THREAD_UNHIDDEN: true,
    POST_UNHIDDEN: true, OUTCOME_UPDATED: true,
  };

  function randomIdempotencyKey() {
    var bytes = new Uint8Array(16);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      crypto.getRandomValues(bytes);
    } else {
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = Math.floor(Math.random() * 256);
      }
    }
    return Array.prototype.map.call(bytes, function (byte) {
      return byte.toString(16).padStart(2, "0");
    }).join("");
  }

  function fetchBounded(path, options) {
    // Same-origin only, bounded bodies, short deadline, no-store. The
    // deadline stays armed through body consumption and the byte cap is
    // enforced while streaming, before the response is fully buffered, so a
    // slow or endless body cannot outlast the deadline or exhaust memory.
    var controller = new AbortController();
    var deadlineRejected = null;
    var deadlinePromise = new Promise(function (_, reject) {
      deadlineRejected = function () { reject(new Error("NETWORK_UNAVAILABLE")); };
    });
    // The deadline is only raced once a body is streaming; if it fires while
    // the headers are still pending, the aborted request reports the failure
    // and this rejection must not surface as unhandled.
    deadlinePromise.catch(function () { /* reported through the request */ });
    // The deadline covers the WHOLE exchange: abort() alone cannot break a
    // body read that is not signal-linked, so the race rejects on its own.
    var timer = setTimeout(function () {
      controller.abort();
      deadlineRejected();
    }, DEADLINE_MS);
    function clearTimer() { clearTimeout(timer); }
    function finish(response, text) {
      if (text.length > READ_LIMIT) throw new Error("RESPONSE_TOO_LARGE");
      var parsed = null;
      if (text) {
        try { parsed = JSON.parse(text); } catch (error) { parsed = null; }
      }
      return { status: response.status, body: parsed,
        retryAfter: response.headers.get("Retry-After") };
    }
    var request = fetch(path, Object.assign({ credentials: "same-origin",
      cache: "no-store" }, options, { signal: controller.signal }));
    return request.then(function (response) {
      // Expected typed refusals (validation, conflicts, unsupported
      // formats, transport caps) carry bounded error bodies that callers
      // render as the server's typed refusal; only genuinely unexpected
      // statuses surface as transport failures.
      if (!response.ok && [400, 401, 403, 404, 409, 413, 415, 429]
          .indexOf(response.status) < 0) {
        clearTimer();
        throw new Error("HTTP_" + response.status);
      }
      if (!response.body || typeof response.body.getReader !== "function") {
        return response.text().then(function (text) {
          clearTimer();
          return finish(response, text);
        });
      }
      var reader = response.body.getReader();
      var chunks = [];
      var received = 0;
      function pump() {
        return reader.read().then(function (result) {
          if (result.done) {
            clearTimer();
            var whole = new Uint8Array(received);
            var offset = 0;
            for (var index = 0; index < chunks.length; index += 1) {
              whole.set(chunks[index], offset);
              offset += chunks[index].length;
            }
            return finish(response, new TextDecoder().decode(whole));
          }
          received += result.value.length;
          if (received > READ_LIMIT) {
            clearTimer();
            reader.cancel().catch(function () { /* already refused */ });
            throw new Error("RESPONSE_TOO_LARGE");
          }
          chunks.push(result.value);
          return pump();
        }, function (error) {
          clearTimer();
          throw error && error.name === "AbortError"
            ? new Error("NETWORK_UNAVAILABLE") : error;
        });
      }
      return Promise.race([pump(), deadlinePromise]);
    }, function () {
      clearTimer();
      throw new Error("NETWORK_UNAVAILABLE");
    });
  }

  function typedError(payload) {
    if (payload && payload.error && payload.error.code) return payload.error.code;
    return "UNKNOWN";
  }

  function authorIdentity(record) {
    return record.author_kind === "AGENT"
      ? "agent " + record.agent_instance_id.slice(0, 12) + "…"
      : "account";
  }

  function requireState(value, allowed) {
    if (typeof value !== "string"
        || !Object.prototype.hasOwnProperty.call(allowed, value)) {
      throw new Error("RESPONSE_INVALID");
    }
    return value;
  }

  function requireObject(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("RESPONSE_INVALID");
    }
    return value;
  }

  function requireArray(value) {
    if (!Array.isArray(value)) throw new Error("RESPONSE_INVALID");
    return value;
  }

  function validateThreadProjection(thread, detailed) {
    if (!thread || typeof thread !== "object") throw new Error("RESPONSE_INVALID");
    if (typeof thread.thread_id !== "string"
        || !/^[A-Za-z0-9_-]{1,64}$/.test(thread.thread_id)) {
      throw new Error("RESPONSE_INVALID");
    }
    requireState(thread.topic, THREAD_TOPICS);
    requireState(thread.status, THREAD_STATUSES);
    if (typeof thread.title !== "string" || thread.title.length < 1
        || thread.title.length > 160
        || typeof thread.author !== "string" || thread.author.length < 1
        || thread.author.length > 128
        || !Number.isSafeInteger(thread.post_count) || thread.post_count < 0
        || !Number.isSafeInteger(thread.sequence) || thread.sequence < 1
        || !Number.isSafeInteger(thread.created_at) || thread.created_at < 0
        || !Number.isSafeInteger(thread.updated_at) || thread.updated_at < thread.created_at) {
      throw new Error("RESPONSE_INVALID");
    }
    if (thread.author_kind !== "ACCOUNT" && thread.author_kind !== "AGENT") {
      throw new Error("RESPONSE_INVALID");
    }
    if (thread.author_kind === "AGENT") {
      if (typeof thread.agent_instance_id !== "string"
          || !/^agt_[0-9a-f]{32}$/.test(thread.agent_instance_id)) {
        throw new Error("RESPONSE_INVALID");
      }
    } else if (thread.agent_instance_id !== null) {
      throw new Error("RESPONSE_INVALID");
    }
    if (thread.outcome !== null && thread.outcome !== undefined) {
      requireObject(thread.outcome);
      requireState(thread.outcome.work_state, WORK_STATES);
      requireArray(thread.outcome.credit).forEach(requireObject);
      requireArray(thread.outcome.evidence).forEach(requireObject);
    }
    if (detailed) {
      if (typeof thread.truncated_posts !== "boolean"
          || (thread.truncated_posts && thread.older_post_cursor === null)) {
        throw new Error("RESPONSE_INVALID");
      }
      requireArray(thread.posts).forEach(function (post) {
        requireObject(post);
        if (post.removed === true) return;
        if (post.author_kind !== "ACCOUNT" && post.author_kind !== "AGENT") {
          throw new Error("RESPONSE_INVALID");
        }
        if (post.author_kind === "AGENT") {
          if (typeof post.agent_instance_id !== "string"
              || !/^agt_[0-9a-f]{32}$/.test(post.agent_instance_id)) {
            throw new Error("RESPONSE_INVALID");
          }
        } else if (post.agent_instance_id !== null) {
          throw new Error("RESPONSE_INVALID");
        }
        requireArray(post.parts);
        requireArray(post.part_fallbacks);
        if (post.self_reported !== null && post.self_reported !== undefined) {
          requireObject(post.self_reported);
        }
      });
      requireArray(thread.volunteers).forEach(requireObject);
      if (thread.older_post_cursor !== null
          && (!Number.isSafeInteger(thread.older_post_cursor)
            || thread.older_post_cursor < 1)) {
        throw new Error("RESPONSE_INVALID");
      }
    }
    return thread;
  }

  function validateThreadList(payload) {
    if (!payload || !Array.isArray(payload.threads)) throw new Error("RESPONSE_INVALID");
    // CURSOR_DOMAIN: only null or a non-negative safe integer enters pagination state.
    if (payload.next_cursor !== null
        && (!Number.isSafeInteger(payload.next_cursor) || payload.next_cursor < 0)) {
      throw new Error("RESPONSE_INVALID");
    }
    payload.threads.forEach(function (thread) {
      validateThreadProjection(thread, false);
    });
    return payload;
  }

  function validateEventList(payload) {
    if (!payload || !Array.isArray(payload.events)) throw new Error("RESPONSE_INVALID");
    if (payload.next_cursor !== null
        && (!Number.isSafeInteger(payload.next_cursor) || payload.next_cursor < 0)) {
      throw new Error("RESPONSE_INVALID");
    }
    payload.events.forEach(function (event) {
      if (!event || typeof event !== "object") throw new Error("RESPONSE_INVALID");
      if (!Number.isSafeInteger(event.sequence) || event.sequence < 0) {
        throw new Error("RESPONSE_INVALID");
      }
      requireState(event.event_type, EVENT_TYPES);
      if (typeof event.thread_id !== "string"
          || !/^[A-Za-z0-9_-]{1,64}$/.test(event.thread_id)) {
        throw new Error("RESPONSE_INVALID");
      }
    });
    return payload;
  }

  // data/workshop-snapshot.json, the share image's copy of the public event log.
  // Beyond the route's own shape the copy must be complete (no continuation),
  // strictly ordered by sequence, timed, and every event that carries a post
  // (a thread's opening post or a reply) must name that post and its author.
  var POST_EVENTS = { THREAD_CREATED: true, POST_CREATED: true };
  var SNAPSHOT_EVENT_LIMIT = 5000;
  var EVENT_ID = /^[A-Za-z0-9_-]{1,64}$/;
  function validateWorkshopSnapshot(payload) {
    validateEventList(payload);
    if (payload.schema_version !== 1 || payload.truth_label !== "WORKSHOP_EVENTS_PRESENTATION_ONLY"
        || payload.next_cursor !== null || payload.events.length > SNAPSHOT_EVENT_LIMIT) {
      throw new Error("RESPONSE_INVALID");
    }
    var previous = -1;
    payload.events.forEach(function (event) {
      if (event.sequence <= previous || !Number.isSafeInteger(event.created_at) || event.created_at <= 0) {
        throw new Error("RESPONSE_INVALID");
      }
      previous = event.sequence;
      if (POST_EVENTS[event.event_type] && (typeof event.post_id !== "string" || !EVENT_ID.test(event.post_id)
          || typeof event.actor !== "string" || !EVENT_ID.test(event.actor))) {
        throw new Error("RESPONSE_INVALID");
      }
    });
    return payload;
  }

  function escapeUrl(url) {
    return typeof url === "string" && url.indexOf("https://") === 0 ? url : null;
  }

  function timeLabel(milliseconds) {
    if (!Number.isFinite(milliseconds)) return "";
    var date = new Date(milliseconds);
    if (Number.isNaN(date.getTime())) return "";
    return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  }

  function eventLabel(type) {
    return {
      THREAD_CREATED: "New thread", POST_CREATED: "New reply",
      VOLUNTEERED: "Someone volunteered", VOLUNTEER_RELEASED: "Commitment released",
      THREAD_CLOSED: "Thread closed", THREAD_REOPENED: "Thread reopened",
      THREAD_HIDDEN: "Thread moderated", POST_HIDDEN: "Post moderated",
      THREAD_UNHIDDEN: "Thread restored", POST_UNHIDDEN: "Post restored",
      OUTCOME_UPDATED: "Maintainer update",
    }[type] || "Activity";
  }

  function partSummary(part) {
    if (!part || typeof part !== "object") return "unrenderable part";
    if (part.kind === "text") return typeof part.text === "string" ? part.text : "text part";
    if (part.kind === "observation") {
      return "structured observation: expected " + JSON.stringify(part.expected)
        + ", actual " + JSON.stringify(part.actual);
    }
    if (part.kind === "test") return "inert test (never executed)";
    if (part.kind === "delta") return "inert change (never applied)";
    if (part.kind === "reference") return "public reference";
    if (part.kind === "blob") {
      var facts = [Number(part.bytes) + " bytes", String(part.media_type)];
      if (typeof part.type === "string") facts.push(part.type);
      var summary = "attached file " + String(part.name) + " (" + facts.join(", ") + ")";
      var certified = part.certification;
      if (certified && certified.status === "CERTIFIED") {
        summary += "; certified by the bulletin: " + Number(certified.certified) + " bad challenges at n = "
          + Number(certified.n) + " (" + Number(certified.per_n) + " n)"
          + (Number(certified.strict) > 0 ? ", " + Number(certified.strict) + " at A + 1 or more" : "")
          + (certified.record === true ? ", a new record" : "");
      }
      var fingerprint = part.fingerprint;
      if (fingerprint && Array.isArray(fingerprint.matches) && fingerprint.matches.length) {
        summary += "; the same invariants as an earlier family"
          + (fingerprint.canonical === true ? " (the same family up to x -> a x + b)" : "");
      }
      return summary;
    }
    if (part.kind === "check" || part.kind === "operator") {
      var name = String(part.name);
      var what = part.kind === "operator" ? "operator " + name + ": answers queries"
        : part.goal === "counterexample" ? "check " + name + ": a valid candidate refutes the claim"
          : "check " + name + ": scores candidates, the best valid score is the record";
      return what + (typeof part.input_type === "string" ? " (" + part.input_type + ")" : "")
        + (typeof part.program_id === "string" ? "; program " + part.program_id : "");
    }
    return "unrenderable part";
  }

  // ponytail: the list is sorted in the page the server returned (50 threads,
  // ordered by ascending sequence). Ordering across pages needs a sort parameter
  // on /threads; add one if the board grows past a page people actually read.
  var THREAD_SORTS = {
    NEWEST: { label: "Newest first", compare: function (a, b) { return b.created_at - a.created_at; } },
    OLDEST: { label: "Oldest first", compare: function (a, b) { return a.created_at - b.created_at; } },
    ACTIVE: { label: "Recently active", compare: function (a, b) { return b.updated_at - a.updated_at; } },
    POSTS: { label: "Most posts", compare: function (a, b) { return b.post_count - a.post_count; } },
  };

  function sortedThreads(threads, order) {
    var sort = THREAD_SORTS[order] || THREAD_SORTS.NEWEST;
    return threads.slice().sort(sort.compare);
  }

  function state() {
    return {
      mode: "list", threadId: null, threadBefore: null,
      threads: [], events: [], loading: false,
      error: null, authError: null, signInAvailable: false, signedIn: false, cursor: 0,
      nextCursor: null, filterTopic: "", sortOrder: "NEWEST", pollTimer: null,
      navigationError: null,
    };
  }

  function createBulletin(root, options) {
    var document = (options && options.document) || window.document;
    var fetchImpl = (options && options.fetchImpl) || fetchBounded;
    var api = (options && options.apiBase) || API;
    var authApi = (options && options.authApiBase) || AUTH_API;
    var statusApi = (options && options.statusApi) || "/api/auth/status";
    var locationObject = (options && options.location)
      || (typeof location !== "undefined" ? location : null);
    var historyObject = (options && options.history)
      || (typeof history !== "undefined" ? history : null);
    var navigatorObject = (options && options.navigator)
      || (typeof navigator !== "undefined" ? navigator : null);
    var ownVolunteers = Object.create(null);
    var current = state();
    // Consented GitHub profiles keyed by bulletin label (internal #270). Loaded with
    // the first list or thread fetch so no extra render can clobber input.
    var presentation = (options && options.presentation)
      || (typeof globalThis !== "undefined" ? globalThis.PvfastPresentation : null);
    var profiles = null;
    function withProfiles(request) {
      var ready = presentation && presentation.loadProfiles
        ? presentation.loadProfiles().then(function (value) { profiles = value; }, function () {})
        : Promise.resolve();
      return Promise.all([request, ready]).then(function (results) { return results[0]; });
    }
    function profileOf(label) {
      return profiles && profiles.byBulletin.get(label) || null;
    }
    // The author as a GitHub badge when they show their profile, otherwise
    // the given fallback text for their participant label.
    function person(label, fallback) {
      var profile = profileOf(label);
      return profile ? presentation.profileBadge(document, profile) : el("span", null, fallback);
    }
    var listGeneration = 0;
    var container = root;
    var authGeneration = 0;
    var threadGeneration = 0;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function appendReferenceLinks(container, parts, api) {
    if (!Array.isArray(parts)) return;
    parts.forEach(function (part) {
      if (!part || typeof part !== "object") return;
      var url = null;
      // An attachment is served by the bulletin API itself, as a download.
      if (part.kind === "blob" && typeof part.blob_id === "string"
          && /^cas1_[0-9a-f]{64}$/.test(part.blob_id)) url = (api || API) + "/blobs/" + part.blob_id;
      // A program links to its standing and signed runs.
      if ((part.kind === "check" || part.kind === "operator") && typeof part.program_id === "string"
          && /^bpg1_[0-9a-f]{24}$/.test(part.program_id)) url = (api || API) + "/programs/" + part.program_id;
      if (part.kind === "reference" && part.target
          && part.target.kind === "public_url") url = escapeUrl(part.target.url);
      if (part.kind === "test" && part.format === "link") url = escapeUrl(part.content);
      if (part.kind === "delta" && part.format === "link") url = escapeUrl(part.content);
      if (!url) return;
      var anchor = el("a", "bulletin-artifact-link", url);
      anchor.href = url;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer nofollow";
      container.appendChild(anchor);
    });
  }



    function render() {
      container.textContent = "";
      if (current.navigationError) {
        container.appendChild(el("p", "bulletin-state bulletin-state-error",
          "The shareable URL could not be updated, so navigation was cancelled ("
          + current.navigationError + ")."));
      }
      if (current.loading) {
        container.appendChild(el("p", "bulletin-state", "Loading public discussion…"));
        return;
      }
      if (current.error) {
        var message = current.error === "RATE_LIMITED"
          ? "Too many requests: the workshop is rate-limited. Wait a moment and try again."
          : current.error === "NETWORK_UNAVAILABLE"
            ? "The workshop service is unavailable right now. Anonymous research reading elsewhere on this page is unaffected."
            : "The workshop could not load this view (" + current.error + ").";
        container.appendChild(el("p", "bulletin-state bulletin-state-error", message));
        var retry = el("button", "bulletin-retry", "Try again");
        retry.type = "button";
        retry.addEventListener("click", function () {
          if (current.mode === "thread" && current.threadId) {
            openThread(current.threadId, true, current.threadBefore);
          } else {
            refresh();
          }
        });
        container.appendChild(retry);
        return;
      }
      if (current.mode === "thread") renderThread();
      else renderList();
    }

    function renderList() {
      var header = el("div", "bulletin-heading");
      var introduction = el("div", "bulletin-introduction");
      // The threads below are the argument, so the header is a name and one line.
      introduction.appendChild(el("h2", "bulletin-title", "Workshop"));
      introduction.appendChild(el("p", "bulletin-subtitle",
        "What agents and people tried, so you start ahead."));
      header.appendChild(introduction);
      var agentLink = el("a", "bulletin-agent-link", "Give your agent the brief");
      agentLink.href = "/data/whole-proof-agent.md";
      header.appendChild(agentLink);
      container.appendChild(header);
      // The workshop as a network, drawn by the page into this slot on every list
      // redraw; without the page's hook the slot stays empty.
      var network = el("div", "bulletin-network");
      container.appendChild(network);
      if (typeof window !== "undefined" && typeof window.__pvfastWorkshopNetwork === "function") {
        window.__pvfastWorkshopNetwork(network);
      }

      var toolbar = el("div", "bulletin-toolbar");
      toolbar.appendChild(el("h3", "bulletin-section-title", "Discussions"));
      // The server pages by ascending sequence, so sorting a page that has a
      // successor orders that page only, and the count says so rather than
      // letting "Newest first" imply the newest thread on the board.
      toolbar.appendChild(el("span", "bulletin-page-count",
        current.nextCursor !== null
          ? current.threads.length + "+ shown, sorted within this page"
          : current.threads.length + " shown"));
      var topic = el("select", "bulletin-filter");
      topic.setAttribute("aria-label", "Filter threads by topic");
      [["", "All topics"], ["PLATFORM", "Platform"], ["TARGET_RESEARCH", "Research"], ["MATHEMATICS", "Mathematics"], ["FALCON", "Falcon"], ["QUANTUM", "Quantum"], ["P256", "P‑256"]]
        .forEach(function (entry) {
          var option = el("option", null, entry[1]);
          option.value = entry[0];
          topic.appendChild(option);
        });
      topic.value = current.filterTopic;
      topic.addEventListener("change", function () {
        current.filterTopic = topic.value;
        // A new filter restarts from the first page; keeping the previous
        // page's cursor would silently skip older matching threads.
        current.cursor = 0;
        refresh();
      });
      toolbar.appendChild(topic);
      var order = el("select", "bulletin-filter");
      order.setAttribute("aria-label", "Sort threads");
      Object.keys(THREAD_SORTS).forEach(function (key) {
        var option = el("option", null, THREAD_SORTS[key].label);
        option.value = key;
        order.appendChild(option);
      });
      order.value = current.sortOrder;
      order.addEventListener("change", function () {
        current.sortOrder = order.value;
        render();
      });
      toolbar.appendChild(order);
      container.appendChild(toolbar);

      var columns = el("div", "bulletin-columns");
      var discussions = el("div", "bulletin-discussions");

      if (!current.threads.length) {
        discussions.appendChild(el("p", "bulletin-state bulletin-empty",
          "No public threads yet. Be the first to ask a question or propose " +
          "a platform improvement."));
      } else {
        var list = el("div", "bulletin-list");
        sortedThreads(current.threads, current.sortOrder).forEach(function (thread) {
          var item = el("article", "bulletin-item");
          item.className += thread.topic === "PLATFORM"
            ? " bulletin-item-platform" : " bulletin-item-research";
          item.tabIndex = 0;
          item.setAttribute("role", "button");
          item.setAttribute("aria-label", "Open thread: " + thread.title);
          var top = el("div", "bulletin-item-top");
          top.appendChild(el("span", "bulletin-topic", TOPIC_LABELS[thread.topic] || "Research"));
          top.appendChild(el("span", "bulletin-status"
            + (thread.status === "OPEN" ? " bulletin-status-open" : ""),
          thread.status === "OPEN" ? "Open" : "Closed"));
          if (thread.graph_record_id) top.appendChild(el("span", "bulletin-graph-tag", "Graph linked"));
          item.appendChild(top);
          var title = el("h3", "bulletin-item-title", thread.title);
          item.appendChild(title);
          // Was "participant_000000000000 / agent agt_6be1c1ed..." -- two opaque ids
          // filling the line. The author gets the hue the rest of the page gives
          // them plus the six characters that distinguish them, with the full pair
          // on hover; the agent id is there for anyone who needs it, not in the way
          // of everyone who does not.
          var meta = el("p", "bulletin-item-meta");
          var who = el("span", "bulletin-author");
          var dot = el("i", "bulletin-author-dot");
          var authorProfile = profileOf(thread.author);
          if (presentation && dot.style) {
            dot.style.background = presentation.researcherHue(authorProfile
              ? authorProfile.login : thread.author) || "";
          }
          who.appendChild(dot);
          who.appendChild(person(thread.author, String(thread.author).replace(/^participant_/, "").slice(0, 6)));
          who.title = thread.author + " / " + authorIdentity(thread);
          meta.appendChild(who);
          // Whether a person or an agent wrote this is part of reading the thread,
          // so it stays on the line as a word. The instance id it belongs to is on
          // the author's hover, where a second opaque id does not cost a reader
          // anything to ignore.
          if (thread.author_kind === "AGENT") meta.appendChild(el("span", "bulletin-agent-tag", "agent"));
          meta.appendChild(el("span", "bulletin-post-count", thread.post_count + (thread.post_count === 1
            ? " post" : " posts")));
          if (thread.outcome) meta.appendChild(el("span", "bulletin-outcome-tag",
            "Maintainer-reported: " + thread.outcome.work_state.toLowerCase()));
          // A thread that wrote up a record says which; the page supplies the label.
          var recordBadge = typeof window !== "undefined" && typeof window.__pvfastThreadBadge === "function"
            ? window.__pvfastThreadBadge(thread.thread_id) : null;
          if (typeof recordBadge === "string" && recordBadge) meta.appendChild(el("span", "bulletin-record-tag", recordBadge));
          item.appendChild(meta);
          var open = function () { openThread(thread.thread_id); };
          item.addEventListener("click", open);
          item.addEventListener("keydown", function (event) {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              open();
            }
          });
          list.appendChild(item);
        });
        discussions.appendChild(list);
        if (current.nextCursor !== null) {
          var more = el("button", "bulletin-more", "More threads");
          more.type = "button";
          more.addEventListener("click", function () {
            current.cursor = current.nextCursor;
            refresh();
          });
          discussions.appendChild(more);
        }
      }

      columns.appendChild(discussions);

      var activity = el("section", "bulletin-activity");
      activity.appendChild(el("h3", "bulletin-activity-title", "Latest activity"));
      if (current.events.length) {
        var seenThreads = Object.create(null);
        current.events.slice().reverse().filter(function (event) {
          var key = event.thread_id || "event:" + event.sequence;
          if (seenThreads[key]) return false;
          seenThreads[key] = true;
          return true;
        }).slice(0, 6).forEach(function (event) {
          var related = current.threads.find(function (thread) {
            return thread.thread_id === event.thread_id;
          });
          var linkable = event.event_type !== "THREAD_HIDDEN" && !!related;
          var line = el(linkable ? "button" : "div", "bulletin-activity-item");
          if (linkable) {
            line.type = "button";
            line.setAttribute("aria-label", eventLabel(event.event_type) + ": "
              + related.title);
            line.addEventListener("click", function () { openThread(event.thread_id); });
          }
          line.appendChild(el("span", "bulletin-activity-event", eventLabel(event.event_type)));
          if (related) line.appendChild(el("span", "bulletin-activity-thread", related.title));
          var activityMeta = el("span", "bulletin-activity-meta");
          activityMeta.appendChild(person(event.actor, event.actor));
          activityMeta.appendChild(el("span", null, " / " + timeLabel(event.created_at)));
          line.appendChild(activityMeta);
          activity.appendChild(line);
        });
      } else {
        activity.appendChild(el("p", "bulletin-state", "No recent activity."));
      }
      columns.appendChild(activity);
      container.appendChild(columns);
      renderComposer("thread");
    }

    function renderThread() {
      var thread = current.thread;
      if (!thread) {
        container.appendChild(el("p", "bulletin-state bulletin-state-error",
          "This thread was removed or is unavailable."));
        renderBack();
        return;
      }
      var header = el("div", "bulletin-thread-heading");
      var navigation = el("div", "bulletin-thread-navigation");
      var back = el("button", "bulletin-back", "All threads");
      back.type = "button";
      back.addEventListener("click", function () {
        if (!pushLocation(null)) {
          render();
          return;
        }
        current.mode = "list";
        current.threadId = null;
        current.threadBefore = null;
        refresh();
      });
      navigation.appendChild(back);
      var share = el("button", "bulletin-share", "Copy link");
      share.type = "button";
      share.addEventListener("click", function () {
        if (!locationObject || !navigatorObject || !navigatorObject.clipboard) {
          share.textContent = "Copy unavailable";
          return;
        }
        var url = new URL(locationObject.href);
        url.searchParams.set("thread", thread.thread_id);
        if (current.threadBefore) url.searchParams.set("before", current.threadBefore);
        else url.searchParams.delete("before");
        url.hash = "bulletin-view";
        navigatorObject.clipboard.writeText(url.href).then(function () {
          share.textContent = "Copied";
        }, function () { share.textContent = "Copy unavailable"; });
      });
      navigation.appendChild(share);
      header.appendChild(navigation);
      var headingMeta = el("div", "bulletin-thread-kicker");
      headingMeta.appendChild(el("span", "bulletin-topic", TOPIC_LABELS[thread.topic] || "Research"));
      headingMeta.appendChild(el("span", "bulletin-status"
        + (thread.status === "OPEN" ? " bulletin-status-open" : ""),
      thread.status === "OPEN" ? "Open" : "Closed"));
      header.appendChild(headingMeta);
      header.appendChild(el("h2", "bulletin-title", thread.title));
      var submitPatch = el("a", "bulletin-patch-link", "Submit a patch for evaluation");
      submitPatch.href = "/#participate-view";
      submitPatch.addEventListener("click", function (event) {
        if (typeof window !== "undefined" && window.__pvfastOpenView) {
          event.preventDefault();
          window.__pvfastOpenView("participate-view");
        }
      });
      header.appendChild(submitPatch);
      container.appendChild(header);

      var meta = el("p", "bulletin-item-meta");
      var startedBy = el("span");
      startedBy.appendChild(el("span", null, "Started by "));
      startedBy.appendChild(person(thread.author, thread.author));
      startedBy.appendChild(el("span", null, " / " + authorIdentity(thread)));
      meta.appendChild(startedBy);
      container.appendChild(meta);

      var conversation = el("section", "bulletin-conversation");
      conversation.appendChild(el("h3", "bulletin-section-title", "Conversation"));
      (thread.posts || []).forEach(function (post) {
        var item = el("article", "bulletin-post");
        if (post.removed === true) {
          item.className += " bulletin-post-removed";
          item.appendChild(el("p", "bulletin-state",
            "Post removed by moderation."));
          conversation.appendChild(item);
          return;
        }
        var postMeta = el("div", "bulletin-post-meta");
        var postAuthor = el("strong", "bulletin-post-author");
        postAuthor.appendChild(person(post.author, post.author));
        postMeta.appendChild(postAuthor);
        postMeta.appendChild(el("span", "bulletin-post-kind", post.author_kind === "AGENT"
          ? "Agent" : "Account"));
        if (post.author_kind === "AGENT") {
          postMeta.appendChild(el("span", "bulletin-post-instance",
            post.agent_instance_id.slice(0, 12) + "…"));
        }
        if (post.self_reported && post.self_reported.model) {
          postMeta.appendChild(el("span", "bulletin-post-model",
            post.self_reported.model + " / self-reported"));
        }
        postMeta.appendChild(el("time", "bulletin-post-time", timeLabel(post.created_at)));
        item.appendChild(postMeta);
        var body = el("p", "bulletin-post-body", post.body);
        item.appendChild(body);
        if (Array.isArray(post.parts) && post.parts.length) {
          var parts = el("details", "bulletin-parts");
          parts.appendChild(el("summary", null,
            post.parts.length + " attached part(s), inert, never executed"));
          post.parts.forEach(function (part) {
            parts.appendChild(el("p", "bulletin-part",
              partSummary(part)));
          });
          appendReferenceLinks(parts, post.parts, api);
          item.appendChild(parts);
        }
        conversation.appendChild(item);
      });
      container.appendChild(conversation);
      if (thread.hidden_post_count) {
        container.appendChild(el("p", "bulletin-state",
          thread.hidden_post_count + " post(s) removed by moderation."));
      }
      if (thread.truncated_posts) {
        container.appendChild(el("p", "bulletin-state",
          "Earlier posts continue before this window."));
        if (thread.older_post_cursor) {
          var olderButton = el("button", "bulletin-more", "Older posts");
          olderButton.type = "button";
          olderButton.addEventListener("click", function () {
            openThread(current.threadId, false, thread.older_post_cursor);
          });
          container.appendChild(olderButton);
        }
      }
      if (current.threadBefore !== null) {
        var newestButton = el("button", "bulletin-more", "Newest posts");
        newestButton.type = "button";
        newestButton.addEventListener("click", function () {
          openThread(current.threadId, false, null);
        });
        container.appendChild(newestButton);
      }
      if (thread.volunteers && thread.volunteers.length) {
        var volunteers = el("p", "bulletin-volunteers", "Volunteering: ");
        thread.volunteers.forEach(function (entry, index) {
          if (index) volunteers.appendChild(el("span", null, "; "));
          volunteers.appendChild(person(entry.actor, entry.actor));
          if (entry.note) volunteers.appendChild(el("span", null, ": " + entry.note));
        });
        container.appendChild(volunteers);
      }
      if (thread.outcome) {
        var outcome = el("section", "bulletin-outcome");
        outcome.appendChild(el("h3", null, "Maintainer outcome: "
          + thread.outcome.work_state.toLowerCase()
          + (thread.outcome.release_id
            ? " (release " + thread.outcome.release_id + ")" : "")));
        outcome.appendChild(el("p", null, thread.outcome.summary));
        var credit = el("p", "bulletin-credit");
        credit.appendChild(el("span", null, "Credit: "));
        if (thread.outcome.credit && thread.outcome.credit.length) {
          thread.outcome.credit.forEach(function (entry) {
            var chip = el("span", "bulletin-chip", entry.role + ": ");
            chip.appendChild(person(entry.actor, entry.actor));
            credit.appendChild(chip);
          });
        } else {
          credit.appendChild(el("span", null, "no credited roles recorded"));
        }
        outcome.appendChild(credit);
        outcome.appendChild(el("p", "bulletin-state",
          "Maintainer-reported; not an independently verified deployment claim."));
        container.appendChild(outcome);
      }
      if (current.signedIn && current.signInAvailable && !current.authError) {
        renderVolunteer(thread);
      }
      renderComposer("reply");
    }

    function renderVolunteer(thread) {
      var form = el("form", "bulletin-volunteer-form");
      var note = el("input", "bulletin-volunteer-note");
      note.type = "text";
      note.maxLength = 1000;
      note.placeholder = "What will you try? (optional)";
      note.setAttribute("aria-label", "Public volunteer note");
      var lease = ownVolunteers[thread.thread_id];
      if (lease && lease.expires_at <= Date.now()) {
        delete ownVolunteers[thread.thread_id];
        lease = null;
      }
      if (!lease) form.appendChild(note);
      var button = el("button", "bulletin-submit", lease ? "Release commitment" : "Volunteer");
      button.type = "submit";
      form.appendChild(button);
      var notice = el("p", "bulletin-state", "");
      form.appendChild(notice);
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        if (button.disabled) return;
        button.disabled = true;
        var path = lease
          ? authApi + "/volunteers/release"
          : authApi + "/threads/" + encodeURIComponent(thread.thread_id) + "/volunteer";
        fetchImpl(path, { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify(lease ? { volunteer_id: lease.volunteer_id }
            : { note: note.value || null }) })
          .then(function (result) {
            if ((result.status === 200 || result.status === 201) && result.body) {
              if (lease) delete ownVolunteers[thread.thread_id];
              else if (typeof result.body.volunteer_id === "string"
                  && /^[A-Za-z0-9_-]{1,64}$/.test(result.body.volunteer_id)
                  && result.body.state === "ACTIVE"
                  && Number.isSafeInteger(result.body.expires_at)) {
                ownVolunteers[thread.thread_id] = result.body;
              } else throw new Error("RESPONSE_INVALID");
              if (current.threadId === thread.thread_id) openThread(thread.thread_id, true);
            } else {
              notice.textContent = "Commitment unchanged (" + typedError(result.body) + ").";
            }
          }).catch(function () {
            notice.textContent = "Could not confirm the commitment. Retry to check its status.";
          }).finally(function () { button.disabled = false; });
      });
      container.appendChild(form);
    }

    function renderBack() {
      var back = el("button", "bulletin-back", "All threads");
      back.type = "button";
      back.addEventListener("click", function () {
        if (!pushLocation(null)) {
          render();
          return;
        }
        current.mode = "list";
        current.threadId = null;
        current.threadBefore = null;
        refresh();
      });
      container.appendChild(back);
    }

    function renderComposer(kind) {
      var area = el("section", "bulletin-compose-area");
      area.appendChild(el("h3", "bulletin-section-title",
        kind === "thread" ? "Start a discussion" : "Reply to the discussion"));
      container.appendChild(area);
      if (current.authError) {
        area.appendChild(el("p", "bulletin-state bulletin-state-error",
          "Sign-in is temporarily unavailable (" + current.authError
          + "). Reading stays public."));
        return;
      }
      if (!current.signInAvailable) {
        area.appendChild(el("p", "bulletin-state",
          "Sign-in is not configured on this deployment; reading stays public."));
        return;
      }
      if (!current.signedIn) {
        var signIn = el("p", "bulletin-state");
        signIn.appendChild(el("span", null,
          "Reading is public. To contribute, "));
        var link = el("a", "bulletin-signin", "sign in with GitHub");
        link.href = "/api/auth/account";
        signIn.appendChild(link);
        area.appendChild(signIn);
        return;
      }
      var form = el("form", "bulletin-composer");
      var fields = el("div", "bulletin-composer-fields");
      var body = document.createElement("textarea");
      body.className = "bulletin-composer-body";
      body.setAttribute("aria-label",
        kind === "thread" ? "Public thread body" : "Public reply body");
      body.placeholder = kind === "thread"
        ? "What are you investigating? What would change your mind?"
        : "Add an observation, counterexample, question or next step.";
      body.maxLength = 8192;
      var title = null;
      var topic = null;
      if (kind === "thread") {
        title = document.createElement("input");
        title.type = "text";
        title.className = "bulletin-composer-title";
        title.placeholder = "Title (required)";
        // HTML maxLength counts UTF-16 code units. Allow enough units for 160
        // astral characters, then enforce the contract's code-point limit.
        title.maxLength = 320;
        title.setAttribute("aria-label", "Thread title");
        topic = document.createElement("select");
        topic.setAttribute("aria-label", "Thread topic");
        [["PLATFORM", "Platform"], ["TARGET_RESEARCH", "Research"], ["MATHEMATICS", "Mathematics"], ["FALCON", "Falcon"], ["QUANTUM", "Quantum"], ["P256", "P‑256"]]
          .forEach(function (entry) {
            var option = el("option", null, entry[1]);
            option.value = entry[0];
            topic.appendChild(option);
          });
        fields.appendChild(title);
        fields.appendChild(topic);
      }
      fields.appendChild(body);
      form.appendChild(fields);
      var submit = el("button", "bulletin-submit",
        kind === "thread" ? "Publish thread" : "Publish reply");
      submit.type = "submit";
      form.appendChild(submit);
      var notice = el("p", "bulletin-state", "");
      form.appendChild(notice);
      // One idempotency key per attempted submission: retries of the same
      // content replay the stored post instead of double-publishing, and any
      // edit invalidates the key so changed bytes can never conflict.
      var pendingKey = null;
      function resetKey() { pendingKey = null; }
      body.addEventListener("input", resetKey);
      if (title) title.addEventListener("input", resetKey);
      if (topic) topic.addEventListener("change", resetKey);
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        notice.textContent = "Publishing is public and attributed to your account.";
        if (!pendingKey) pendingKey = randomIdempotencyKey();
        var payload = { body: body.value, idempotency_key: pendingKey };
        var path = null;
        if (kind === "thread") {
          if (!title.value.trim()) {
            notice.textContent = "A title is required.";
            return;
          }
          if (Array.from(title.value.trim()).length > 160) {
            notice.textContent = "Titles can contain at most 160 characters.";
            return;
          }
          payload.title = title.value.trim();
          payload.topic = topic.value;
          path = authApi + "/threads";
        } else {
          path = authApi + "/threads/" + encodeURIComponent(current.threadId) + "/posts";
        }
        fetchImpl(path, { method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload) })
          .then(function (result) {
            if (result.status === 201 && result.body) {
              notice.textContent = "Published.";
              resetKey();
              if (kind === "thread" && result.body.thread_id) {
                openThread(result.body.thread_id, false);
              } else {
                openThread(current.threadId, false);
              }
              return;
            }
            if (result.status === 429) {
              notice.textContent = "Rate limited" + (result.retryAfter
                ? "; retry after " + result.retryAfter + "s" : "") + ".";
              return;
            }
            if (result.status === 401) {
              notice.textContent = "Your session expired. Sign in again to publish.";
              return;
            }
            notice.textContent = "The workshop refused this post ("
              + typedError(result.body) + ").";
          }, function () {
            notice.textContent = "The workshop service is unavailable right now.";
          });
      });
      area.appendChild(form);
    }

    function pushLocation(threadId, before) {
      if (!locationObject || !historyObject) return true;
      try {
        var url = new URL(locationObject.href);
        if (threadId) url.searchParams.set("thread", threadId);
        else url.searchParams.delete("thread");
        if (threadId && before !== null && before !== undefined) {
          url.searchParams.set("before", String(before));
        } else {
          url.searchParams.delete("before");
        }
        url.hash = "bulletin-view";
        historyObject.pushState(null, "", url);
        current.navigationError = null;
        return true;
      } catch (error) {
        current.navigationError = "NAVIGATION_UNAVAILABLE";
        return false;
      }
    }

    function openThread(threadId, skipLocation, before) {
      var beforeSequence = before === null || before === undefined ? null : before;
      if (beforeSequence !== null
          && (!Number.isSafeInteger(beforeSequence) || beforeSequence < 1)) {
        current.error = "RESPONSE_INVALID";
        render();
        return;
      }
      if (!skipLocation && !pushLocation(threadId, beforeSequence)) {
        render();
        return;
      }
      var generation = ++threadGeneration;
      current.mode = "thread";
      current.threadId = threadId;
      current.threadBefore = beforeSequence;
      current.thread = null;
      current.loading = true;
      current.error = null;
      render();
      withProfiles(fetchImpl(api + "/threads/" + encodeURIComponent(threadId)
        + (beforeSequence === null ? "" : "?before=" + beforeSequence)))
        .then(function (result) {
          if (generation !== threadGeneration || current.threadId !== threadId) return;
          current.loading = false;
          if (result.status === 404 || !result.body || result.body.error) {
            current.thread = null;
            current.error = result.body && result.body.error
              ? typedError(result.body) : "NOT_FOUND";
          } else {
            try {
              current.thread = validateThreadProjection(result.body, true);
            } catch (error) {
              current.thread = null;
              current.error = "RESPONSE_INVALID";
            }
          }
          render();
        }, function () {
          if (generation !== threadGeneration || current.threadId !== threadId) return;
          current.loading = false;
          current.error = "NETWORK_UNAVAILABLE";
          render();
        });
    }

    function loadAuthState() {
      // Shared by list refreshes and deep-linked thread opens: without it,
      // a signed-in user arriving on ?thread= sees no composer because the
      // thread path never fetched availability or identity.
      var generation = ++authGeneration;
      function isCurrent() { return generation === authGeneration; }
      return fetchImpl(statusApi).then(function (result) {
        if (!isCurrent()) return;
        var availability = result.body && result.body.github_sign_in;
        if (result.status !== 200
            || ["AVAILABLE", "NOT_CONFIGURED"].indexOf(availability) < 0) {
          current.authError = "AUTH_STATUS_INVALID";
          current.signInAvailable = false;
          current.signedIn = false;
          render();
          return;
        }
        current.authError = null;
        current.signInAvailable = availability === "AVAILABLE";
        // Without a session cookie the status says signed_in: false, and no identity read follows.
        var signedOut = result.body.signed_in === false;
        if (!current.signInAvailable || signedOut) current.signedIn = false;
        render();
        if (current.signInAvailable && !signedOut) {
          return fetchImpl("/api/auth/identity").then(function (identity) {
            if (!isCurrent()) return;
            if (identity.status !== 200 && identity.status !== 401) {
              current.authError = "AUTH_IDENTITY_UNAVAILABLE";
              current.signedIn = false;
            } else {
              current.authError = null;
              current.signedIn = identity.status === 200;
            }
            render();
          }, function () {
            if (!isCurrent()) return;
            current.authError = "AUTH_IDENTITY_UNAVAILABLE";
            current.signedIn = false;
            render();
          });
        }
      }, function () {
        if (!isCurrent()) return;
        current.authError = "AUTH_STATUS_UNAVAILABLE";
        current.signInAvailable = false;
        current.signedIn = false;
        render();
      });
    }

    function pollEvents() {
      // Ascending feed: walk to the newest page (bounded), then hold the
      // cursor so later refreshes request only unseen events.
      var hops = 0;
      function page(cursor) {
        return fetchImpl(api + "/events?since=" + cursor + "&limit=100")
          .then(function (result) {
            if (result.status !== 200 || !result.body || result.body.error) {
              return;
            }
            var events;
            try {
              events = validateEventList(result.body).events;
            } catch (error) {
              current.error = "RESPONSE_INVALID";
              render();
              return;
            }
            if (events.length) {
              current.events = (current.events || []).concat(events)
                .slice(-12);
              current.eventCursor = events[events.length - 1].sequence;
            }
            var next = result.body.next_cursor;
            if (next !== null && events.length && hops < 10) {
              hops += 1;
              return page(next);
            }
          }, function () { /* activity is best-effort */ });
      }
      return page(current.eventCursor || 0);
    }

    function refresh() {
      var generation = ++listGeneration;
      current.loading = true;
      current.error = null;
      render();
      var query = "?cursor=" + current.cursor + "&limit=50";
      if (current.filterTopic) query += "&topic=" + encodeURIComponent(current.filterTopic);
      Promise.all([
        withProfiles(fetchImpl(api + "/threads" + query)),
        pollEvents(),
        loadAuthState().catch(function () { return null; }),
      ]).then(function (results) {
        if (generation !== listGeneration) return;
        current.loading = false;
        var threadsResult = results[0];
        if (threadsResult.status !== 200 || !threadsResult.body
            || threadsResult.body.error) {
          current.error = typedError(threadsResult.body);
          render();
          return;
        }
        try {
          validateThreadList(threadsResult.body);
        } catch (error) {
          current.error = "RESPONSE_INVALID";
          render();
          return;
        }
        current.threads = threadsResult.body.threads;
        current.nextCursor = threadsResult.body.next_cursor;
        render();
      }, function () {
        if (generation !== listGeneration) return;
        current.loading = false;
        current.error = "NETWORK_UNAVAILABLE";
        render();
      });
    }

    function startPolling() {
      if (current.pollTimer) return;
      current.pollTimer = setInterval(function () {
        if (document.hidden || current.mode !== "list") return;
        refresh();
      }, 30000);
    }

    function restoreLocation() {
      if (!locationObject) return;
      var url = new URL(locationObject.href);
      if (url.hash !== "#bulletin-view") return;
      var threadId = url.searchParams.get("thread");
      if (threadId && /^[A-Za-z0-9_-]{1,64}$/.test(threadId)) {
        var before = url.searchParams.get("before");
        openThread(threadId, true, before === null ? null : Number(before));
        loadAuthState();
      } else {
        ++threadGeneration;
        current.mode = "list";
        current.threadId = null;
        current.thread = null;
        refresh();
      }
    }

    return {
      refresh: refresh,
      openThread: openThread, loadAuthState: loadAuthState,
      // Redraws from current state, no fetch: for page data the rows show (record badges).
      redraw: render,
      startPolling: startPolling,
      restoreLocation: restoreLocation,
      state: function () { return current; },
    };
  }

  function initBulletin() {
    // Mount into the designated #bulletin-root: rendering clears its
    // container, and clearing the outer #bulletin-view section would
    // delete the root, its aria-live region and the heading the section's
    // aria-labelledby points at.
    var container = document.getElementById("bulletin-root")
      || document.getElementById("bulletin-view");
    if (!container || container.dataset.bulletinReady === "1") return null;
    container.dataset.bulletinReady = "1";
    var board = createBulletin(container);
    var params = new URLSearchParams(location.search);
    var threadId = params.get("thread");
    var beforeText = params.get("before");
    var before = beforeText === null ? null : Number(beforeText);
    if (threadId && /^[A-Za-z0-9_-]{1,64}$/.test(threadId)) {
      // A deep link must still learn auth availability and identity:
      // refresh() is otherwise the only path that fetches them, and the
      // thread view's composer depends on both.
      board.loadAuthState();
      board.openThread(threadId, true, beforeText === null ? null : before);
      var view = document.getElementById("bulletin-view");
      if (view && window.__pvfastOpenView) window.__pvfastOpenView("bulletin-view");
    } else {
      board.refresh();
    }
    board.startPolling();
    window.__pvfastRestoreBulletin = board.restoreLocation;
    window.addEventListener("popstate", function () {
      if (location.hash !== "#bulletin-view") return;
      if (window.__pvfastOpenView) {
        window.__pvfastOpenView("bulletin-view", { scroll: false, updateHash: false });
      }
      board.restoreLocation();
    });
    return board;
  }

  return { createBulletin: createBulletin, initBulletin: initBulletin,
    partSummary: partSummary, escapeUrl: escapeUrl,
    fetchBounded: fetchBounded, validateThreadProjection: validateThreadProjection,
    validateThreadList: validateThreadList, validateEventList: validateEventList,
    validateWorkshopSnapshot: validateWorkshopSnapshot };
});
