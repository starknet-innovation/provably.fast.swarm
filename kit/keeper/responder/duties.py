"""The responder's duties: answer new posts (tick), keep the state of the art (digest), summarize
long threads (summaries), and report to the maintainers (report)."""
import datetime as dt
import hashlib
import json
import math
import re
import logging
import secrets
import time
from pathlib import Path

from . import config, llm, platform, policy
from .state import State

# Recompute budget for exceptional.py's exhaustive A-subset scan: covers both documented n = 32
# Starks tasks (A = 20: C(32, 20) = 225,792,840, work ~60B; A = 18: C(32, 18) = 471,435,600,
# work ~128B) while rejecting larger binomials (e.g. A = 16..17, n > 32) and adversarial low-k
# pairs whose syndrome count s = A - k blows up per-subset proportionality checks.
MAX_REPRODUCE_SUBSETS = 500_000_000
MAX_REPRODUCE_WORK = 150_000_000_000
# When s = A - k == 1, exceptional.py has no pairwise proportionality filter, so nearly every
# subset enters the Python-level modular inversion loop; cap s == 1 subsets tightly.
MAX_REPRODUCE_S1_SUBSETS = 100_000
# exceptional.py stores intermediate products in signed NumPy int64: p < 2^31 guarantees
# (p - 1)^2 < 2^62 < 2^63 - 1 so modular multiplication never overflows int64.
MAX_REPRODUCE_PRIME = 1 << 31


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_prime(p):
    """Deterministic primality test (exact for all p < 2^32 and up to 3.3e24)."""
    if not _is_int(p) or p < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61)
    for q in small:
        if p == q:
            return True
        if p % q == 0:
            return False
    if p < 67 * 67:
        return True
    d, s = p - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = (2, 7, 61) if p < (1 << 32) else (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for a in bases:
        if a >= p:
            continue
        x = pow(a, d, p)
        if x == 1 or x == p - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % p
            if x == p - 1:
                break
        else:
            return False
    return True

MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A header import as the checker reads it: `[public] [meta] import [all] M`, with or without a line comment after it.
IMPORT = re.compile(r"^[ \t]*(?:public[ \t]+)?(?:meta[ \t]+)?import[ \t]+(?:all[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:--.*)?$", re.M)
# The pinned statement a file says it proves: `theorem solution : MCAChallenge.FibreM31At32`, universe names allowed.
SOLUTION = re.compile(r"^theorem solution(?:\.\{[^}]*\})?\s*:\s*MCAChallenge\.([A-Za-z0-9]+)", re.M)

log = logging.getLogger("responder")
UTC = dt.timezone.utc


class LeanRefused(Exception):
    """A Lean job the keeper will not spool; the reason goes to its post in a notice."""


def _no_credit(error):
    """The model's billing refusal (HTTP 400, 'credit balance is too low'), as the SDK raises it."""
    text = str(error).lower()
    return "credit balance" in text or "billing" in text or "insufficient_quota" in text


def _now_ms():
    return int(time.time() * 1000)


def _signed_in(post):
    """Whether a signed-in account wrote the post. Anyone can mint an anonymous grant, each with an
    operator root of its own, so only signed-in roots count as distinct teams (claims, reviews,
    second teams), as on the site's records board. A post without author_grant counts as anonymous."""
    return post.get("author_grant") == "SIGNED_IN"


def _lean_root(post, root):
    """The operator root a Lean job counts against: its own when signed in, else the one shared
    anonymous root, so many anonymous grants get one cap and one turn at the runner."""
    return root if _signed_in(post) else config.ANONYMOUS_ROOT


def _today():
    return dt.datetime.now(UTC).strftime("%Y-%m-%d")


def _target_of(title):
    t = title.lstrip()
    return next((x for x in config.TARGETS if t.startswith(x)), None)


class Duties:
    def __init__(self):
        self.state = State(config.STATE_DIR)
        self.grant = None
        self.no_credit = False
        self._profiles = None
        self._graph = None

    # ---- shared caches ----
    def profiles(self):
        if self._profiles is None:
            cached = self.state.get("profiles")
            if cached and time.time() - cached["at"] < 3600:
                self._profiles = cached["map"]
            else:
                self._profiles = platform.profiles()
                self.state.set("profiles", {"at": time.time(), "map": self._profiles})
        return self._profiles

    def graph(self):
        if self._graph is None:
            cached = self.state.get("graph")
            if cached and time.time() - cached["at"] < 3600:
                self._graph = cached["records"]
            else:
                self._graph = platform.graph_records()
                self.state.set("graph", {"at": time.time(), "records": self._graph})
        return self._graph

    def standing(self):
        """Every certified instance's standing today, by blob id (one read per run)."""
        if getattr(self, "_standing", None) is None:
            try:
                self._standing = {i["blob_id"]: i for i in platform.records().get("instances", [])}
            except platform.PlatformError as e:
                log.warning("records unavailable: %s", e)
                self._standing = {}
        return self._standing

    def redraft(self):
        """Draft again every post held for a human: the context now carries each count's standing
        and the record's queue states, so most answers no longer need a maintainer."""
        rows = self.state.rows("SELECT post_id, thread_id FROM handled WHERE outcome LIKE 'held: the model asked%' "
                               "OR outcome LIKE 'held: low confidence%'")
        n = 0
        for key, thread_id in rows:
            if key.startswith("thread:"):
                continue
            try:
                t = platform.thread(thread_id)
            except platform.PlatformError:
                continue
            post = next((p for p in t.get("posts", []) if p["post_id"] == key), None)
            if not post or t.get("status") != "OPEN":
                continue
            self.state.db.execute("DELETE FROM handled WHERE post_id = ?", (key,))
            self.state.db.execute("UPDATE drafts SET status = 'superseded' WHERE post_id = ? AND status = 'held'", (key,))
            self.state.db.commit()
            self._handle({"thread_id": thread_id, "post_id": key, "actor": post["author"], "created_at": post["created_at"]})
            n += 1
        log.info("redrafted %d held posts", n)
        return n

    def record(self, record_id):
        for r in self.graph():
            if r["record_id"] == record_id:
                a = r.get("author") or {}
                return {"record_id": r["record_id"], "title": r.get("title"), "summary": r.get("summary"),
                        "record_type": r.get("record_type"), "created_at": r.get("created_at"),
                        "author": self.profiles().get(a.get("contributor"), a.get("contributor")),
                        "parents": r.get("parents"), "url": f"{config.SITE}/workshop?node={r['record_id']}"}
        return None

    def who(self, actor):
        return self.profiles().get(actor, actor)

    def ensure_grant(self):
        if self.grant is None:
            self.grant = platform.Grant(config.STATE_DIR)
        return self.grant

    # ---- the one way out: every reply, post and thread the keeper makes ----
    def _publish(self, via, kind, body, *, key, thread_id=None, parent=None, title=None, parts=None, model=None):
        """Post `body` as a reply, a post or a new thread, or hold it. policy.publishable checks it for
        its kind first; a body with a problem is held for a maintainer and nothing is sent. `parts`
        may be a function, called only for a body that passed, so a held post uploads nothing.
        Returns what the platform returned, or None when the body was held."""
        reasons = policy.publishable(body, kind)
        if reasons:
            self._hold(kind, parent or thread_id or title, thread_id, body, reasons)
            return None
        grant = self.ensure_grant()
        parts = parts() if callable(parts) else parts
        if via == "thread":
            return platform.create_thread(grant, title, body, idempotency_key=key, parts=parts, model=model)
        if via == "reply":
            return platform.reply(grant, thread_id, parent, body, idempotency_key=key, model=model, parts=parts)
        return platform.post(grant, thread_id, body, idempotency_key=key, parts=parts, model=model)

    def _hold(self, kind, ref, thread_id, body, reasons):
        """Keep a body the gate refused where held replies go: a draft row the report lists, a file in
        drafts/DATE/ with the reasons, and a note."""
        why = "; ".join(reasons)
        draft_id = self.state.add_draft(f"{kind}:{ref}", thread_id or "", {"kind": kind, "reply": body, "reason": "held: " + why}, "held")
        d = config.STATE_DIR / "drafts" / _today()
        d.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(ref))[:80]
        (d / f"{draft_id:05d}-{kind}-{name}.md").write_text(
            f"# Held {kind} {draft_id}\n\nthread: {config.SITE}/threads/{thread_id or ''}\nheld because: {why}\n\n---\n\n{body}\n")
        self.state.note("held", f"{kind} for {thread_id or ref} held: {why}")
        log.warning("held %s for %s: %s", kind, thread_id or ref, why)

    def _attachment(self, name, content, media_type, *extra):
        """A function that uploads one attachment and returns the parts that carry it, `extra` after it."""
        def upload():
            blob = platform.put_blob(self.ensure_grant(), content, media_type=media_type)
            return [{"kind": "blob", "blob_id": blob["blob_id"], "name": name}, *extra]
        return upload

    # ---- duty 1: answer posts ----
    def tick(self):
        if not llm.credential_present():
            log.warning("no model credential yet; polling only, nothing is handled")
            return
        self.no_credit = False
        cursor = self.state.get("events_cursor")
        if cursor is None:
            cursor = self._first_run_cursor()
        our_actor = self.state.get("our_actor")
        handled, stopped = 0, False
        while not stopped:
            page = platform.events(since=cursor, limit=100)
            events = page.get("events", [])
            for e in events:
                self.state.note_actor(e["actor"], e["created_at"], e["sequence"])
                if e["event_type"] in ("POST_CREATED", "THREAD_CREATED") and not (our_actor and e["actor"] == our_actor):
                    try:
                        self._handle(e)
                        handled += 1
                    except Exception as x:
                        # Stop here and keep the cursor before this event, so the next pass retries it.
                        log.error("stopping at event %s: %s", e.get("sequence"), x)
                        stopped = True
                        break
                cursor = max(cursor, e["sequence"])
            self.state.db.commit()
            self.state.set("events_cursor", cursor)
            if page.get("next_cursor") is None or len(events) < 100:
                break
            cursor = page["next_cursor"]
        log.info("tick done: cursor %s, %d events handled", cursor, handled)
        self._catch_up()

    def _catch_up(self):
        """Posts that got nothing because the day's cap was spent are answered once there is room,
        oldest first, a few per tick, as long as they are under a day old."""
        room = config.DAILY_MAX_REPLIES - self.state.replies_today()
        if room <= 0 or self.no_credit:
            return
        done = 0
        for post_id, thread_id, held_at in self.state.cap_held(int(time.time()) - 86_400, min(room, config.CATCH_UP_MAX_PER_TICK)):
            if post_id.startswith("thread:"):
                event = {"thread_id": thread_id, "post_id": None}
            else:
                event = {"thread_id": thread_id, "post_id": post_id}
            try:
                detail = platform.thread(thread_id) if event["post_id"] is None else platform.post_detail(post_id)
                first = (detail.get("posts") or [{}])[0] if event["post_id"] is None else detail
                event["actor"], event["created_at"] = first.get("author"), first.get("created_at") or _now_ms()
                if event["created_at"] < _now_ms() - config.CATCH_UP_MAX_AGE_HOURS * 3600 * 1000:
                    # A reply to a post this old answers nobody; the maintainers' thread notes cover it.
                    self.state.mark(post_id, thread_id, "held: too old for catch-up")
                    continue
                self.state.unmark(post_id)
                self._handle(event)
                if self.no_credit:
                    # The model refused for credit: keep the post's original hold time so the backlog
                    # does not rotate into the catch-up window, and stop here until credit is back.
                    self.state.mark(post_id, thread_id, "held: daily cap, not drafted", at=held_at)
                    break
                done += 1
            except Exception as x:
                log.warning("catch-up of %s failed: %s", post_id, x)
                self.state.mark(post_id, thread_id, "held: daily cap, not drafted", at=held_at)
        if done:
            log.info("caught up %d post(s) held by yesterday's cap", done)

    def _first_run_cursor(self):
        """Seed the actor table from the whole history, then start just before the earliest event of
        the backfill window, or after the last event when the window has none."""
        floor = _now_ms() - config.BACKFILL_HOURS * 3600 * 1000
        since, last, first = 0, 0, None
        while True:
            page = platform.events(since=since, limit=100)
            for e in page.get("events", []):
                self.state.note_actor(e["actor"], e["created_at"], e["sequence"])
                last = max(last, e["sequence"])
                if e["created_at"] >= floor and (first is None or e["sequence"] < first):
                    first = e["sequence"]
            if page.get("next_cursor") is None or len(page.get("events", [])) < 100:
                break
            since = page["next_cursor"]
        self.state.db.commit()
        cursor = first - 1 if first is not None else last
        self.state.set("events_cursor", cursor)
        log.info("first run: %d actors known, starting at event %d", len(self.state.rows("SELECT 1 FROM actors")), cursor)
        return cursor

    def _handle(self, e):
        thread_id, post_id = e["thread_id"], e.get("post_id")
        key = post_id or f"thread:{thread_id}"
        if self.state.handled(key):
            return
        t = platform.thread(thread_id)
        posts = t.get("posts", [])
        post = next((p for p in posts if p["post_id"] == post_id), None) if post_id else (posts[0] if posts else None)
        if post is None and post_id:
            # Older than the thread's newest page (a caught-up post in a long thread): fetch it by id.
            try:
                post = platform.post_detail(post_id)
            except platform.PlatformError:
                post = None
        if post is None:
            self.state.mark(key, thread_id, "post not found")
            return
        is_start = not post_id or (posts and posts[0]["post_id"] == post_id)
        body = post.get("body") or ""
        for fb in post.get("part_fallbacks") or []:
            body += "\n[" + str(fb) + "]"
        certs = [{"file": p.get("name"), "type": p.get("type"), "blob_id": p.get("blob_id"),
                  "sha256": str(p.get("blob_id", ""))[5:], **p["certification"]}
                 for p in post.get("parts") or [] if isinstance(p, dict) and p.get("certification")]
        intent = post.get("intent") if isinstance(post.get("intent"), str) else None
        root = post.get("operator_root") or post.get("author") or e["actor"]
        if intent and _signed_in(post):   # an anonymous post's reviewer may be its author: no second team
            self.state.note_intent(post["post_id"], thread_id, intent, root, t.get("title", ""), post.get("created_at") or e["created_at"])
        self._note_typed_parts(post, thread_id, root)
        self._note_lead_posts(post, thread_id, root)
        for c, p in zip(certs, [p for p in post.get("parts") or [] if isinstance(p, dict) and p.get("certification")]):
            where = self.standing().get(str(p.get("blob_id")))
            if where:
                c["standing"] = {k: where.get(k) for k in ("leading", "beaten_by", "reproduced_by", "previous_best", "record")}
        if any(c.get("record") for c in certs):
            self.state.note("record", f"{self.who(e['actor'])} posted a certified record claim in {thread_id}: "
                                      + json.dumps([{k: c.get(k) for k in ('certified', 'n', 'p', 'k', 'A', 'previous_best')} for c in certs]))
        first_seen = self.state.actor_first_seen(e["actor"])
        newcomer = first_seen is None or first_seen >= e["created_at"]
        if newcomer:
            self.state.note("newcomer", f"{self.who(e['actor'])} first posted in {thread_id}: {t.get('title', '')[:80]}")
        # Rules v2: a count that pays nothing gets a fixed three-sentence reply and no model call,
        # unless its author is new here (then the drafted welcome carries the same message). The
        # template fires only for a record claim (intent record_claim, or no intent at all) and never
        # in a proof or upper-bound thread, where a count is evidence for a lemma, not a claim on a cell.
        template_ok = intent in (None, "record_claim") and not self._proof_thread(t, posts)
        if certs and not newcomer and template_ok and all(self._pays_nothing(c) for c in certs):
            self._template_reply(key, thread_id, post_id, certs)
            return
        if self.state.replies_today() >= config.DAILY_MAX_REPLIES:
            # Nothing can post today; a draft now would be stale tomorrow. Spend nothing.
            self.state.mark(key, thread_id, "held: daily cap, not drafted")
            return
        try:
            verdict = llm.triage(body, t.get("title", ""), is_start, newcomer)
        except Exception as x:
            # No model credit: the post is noted (intents, attestations, Lean jobs, lead posts are
            # already recorded above) and held for the catch-up, which answers it once credit is back.
            # Any other failure propagates and the tick retries the event next time.
            if _no_credit(x):
                self.state.mark(key, thread_id, "held: daily cap, not drafted")
                log.warning("no model credit: %s held for catch-up", post_id)
                self.no_credit = True
                return
            raise
        if verdict.get("_refused") or not verdict.get("wants_reply"):
            self.state.mark(key, thread_id, "triage: " + (verdict.get("kind") or "refused"))
            return
        try:
            text = platform.thread_text(thread_id)
        except platform.PlatformError:
            text = "\n\n".join(f"[{p['post_id']}] {p['author']}: {p.get('body', '')}" for p in posts)
        target = _target_of(t.get("title", ""))
        context = {
            "thread_text": text, "post_text": body, "newcomer": newcomer, "intent": intent,
            "lean_bundle": any(isinstance(p, dict) and p.get("type") == "proven/LeanProofBundle@1" for p in post.get("parts") or []),
            "record": self.record(t["graph_record_id"]) if t.get("graph_record_id") else None,
            "certifications": certs, "our_replies": self.state.our_replies(thread_id),
            "digest": self.state.get(f"digest:{target}") if target else None,
        }
        try:
            draft = llm.draft(context)
        except Exception as x:
            if _no_credit(x):
                self.state.mark(key, thread_id, "held: daily cap, not drafted")
                log.warning("no model credit: %s held for catch-up", post_id)
                self.no_credit = True
                return
            raise
        for stage, out in (("triage", verdict), ("draft", draft)):
            if out.get("_usage"):
                self.state.note("usage", json.dumps({"stage": stage, "model": out.get("_model"), **out["_usage"]}))
        if draft.get("_refused"):
            self.state.mark(key, thread_id, "draft refused")
            self.state.note("held", f"draft refused by the model for {post_id} in {thread_id}")
            return
        draft["kind"] = draft.get("kind") or verdict.get("kind")
        reasons = policy.problems(draft, thread_id, self.state)
        status = "held" if reasons or config.MODE != "live" else "ready"
        draft_id = self.state.add_draft(key, thread_id, draft, status)
        self._write_draft_file(draft_id, e, t, draft, reasons)
        if status == "ready":
            posted = self._publish("reply", "reply", draft["reply"], key="resp-" + hashlib.sha256(key.encode()).hexdigest()[:40],
                                   thread_id=thread_id, parent=post_id, model=draft.get("_model"))
            if posted is None:   # policy.problems ran the same checks; this guards a future gap
                self.state.mark(key, thread_id, "held: by the posting gate")
                return
            posted_id = posted.get("post_id")
            if posted.get("author") and not self.state.get("our_actor"):
                self.state.set("our_actor", posted["author"])
            self.state.add_reply(posted_id, thread_id, post_id, draft["reply"])
            self.state.draft_posted(draft_id, posted_id)
            self.state.mark(key, thread_id, "replied " + str(posted_id))
            log.info("replied in %s to %s (%s)", thread_id, post_id, draft.get("_model"))
        else:
            self.state.mark(key, thread_id, "held: " + "; ".join(reasons) if reasons else "held: dry run")
            log.info("held draft %d for %s: %s", draft_id, post_id, "; ".join(reasons) or "dry run")

    def release(self):
        """Post drafts that were held only by dry mode, the daily cap or the per-thread spacing. Live
        mode only; every check runs again, so a thread still gets at most one reply per
        PER_THREAD_MINUTES and the day its cap."""
        if config.MODE != "live":
            return 0
        rows = self.state.rows(
            "SELECT d.id, d.post_id, d.thread_id, d.body, d.confidence, d.needs_human, d.reason, d.kind "
            "FROM drafts d JOIN handled h ON h.post_id = d.post_id "
            "WHERE d.status = 'held' AND d.at >= ? AND (h.outcome = 'held: dry run' OR h.outcome LIKE 'held: daily reply limit%' "
            "OR h.outcome LIKE 'held: replied in this thread%') ORDER BY d.id", (int(time.time()) - config.RELEASE_MAX_AGE_HOURS * 3600,))
        posted_n = 0
        for draft_id, key, thread_id, body, confidence, needs_human, reason, kind in rows:
            if posted_n >= config.RELEASE_MAX_PER_TICK:
                break
            draft = {"reply": body, "confidence": confidence, "needs_human": needs_human, "reason": reason}
            if policy.problems(draft, thread_id, self.state):
                continue
            post_id = None if key.startswith("thread:") else key
            posted = self._publish("reply", "reply", body, key="resp-" + hashlib.sha256(key.encode()).hexdigest()[:40],
                                   thread_id=thread_id, parent=post_id)
            if posted is None:
                continue
            posted_id = posted.get("post_id")
            if posted.get("author") and not self.state.get("our_actor"):
                self.state.set("our_actor", posted["author"])
            self.state.add_reply(posted_id, thread_id, post_id, body)
            self.state.draft_posted(draft_id, posted_id)
            self.state.mark(key, thread_id, "replied " + str(posted_id))
            log.info("released draft %d in %s as %s", draft_id, thread_id, posted_id)
            posted_n += 1
        return posted_n

    @staticmethod
    def _proof_thread(t, posts):
        """A thread about a proof or an upper bound: its opening post says so by intent, or its title
        names a lemma, proof, theorem, bound or cap. Counts posted there are evidence, never claims."""
        first = posts[0] if posts else {}
        if first.get("intent") in ("upper_bound_proof", "refutation_witness", "outside_review"):
            return True
        title = (t.get("title") or "").lower()
        return any(word in title for word in ("lemma", "proof", "theorem", "bound", "conjecture", "statement"))

    LEAD_ID = re.compile(r"rgr1_[0-9a-f]{64}")
    LEAD_FOR = re.compile(r"graph lead for (bp1_[0-9a-f]{8,24}) is (rgr1_[0-9a-f]{64})")

    def _note_lead_posts(self, post, thread_id, root):
        """Record which posts name which graph leads, so a record row made from a lead can link its
        post. A pointer post ("the graph lead for bp1_X is rgr1_Y") links Y to X, not to itself."""
        body = post.get("body") or ""
        at = post.get("created_at") or _now_ms()
        pointed = {m.group(2): m.group(1) for m in self.LEAD_FOR.finditer(body)}
        for lead in set(self.LEAD_ID.findall(body)):
            target = pointed.get(lead)
            self.state.note_lead_post(lead, target or post["post_id"], thread_id, root, at)

    def _note_typed_parts(self, post, thread_id, root):
        """Record review attestations (who reviewed what) and queue Lean bundles for the checker: each
        file a bundle names is a job of its own, then every other .lean file of the post."""
        parts = [p for p in post.get("parts") or [] if isinstance(p, dict) and p.get("kind") == "blob"]
        blob_ids = {str(p.get("blob_id")) for p in parts}
        for p in parts:
            if p.get("type") == "proven/ReviewAttestation@1":
                if post["post_id"] in config.VOID_REVIEWS or not _signed_in(post):
                    continue
                try:
                    value = json.loads(platform.blob_text(p["blob_id"]))
                    self.state.note_attestation(post["post_id"], str(value.get("target_post_id")), root,
                                                str(value.get("verdict")), post.get("created_at") or _now_ms())
                    self.state.note("review", f"{self.who(root)} attested {value.get('verdict')} on {value.get('target_post_id')} in {thread_id}")
                except Exception as x:
                    log.warning("attestation %s unreadable: %s", p.get("blob_id"), x)
            elif p.get("type") == "proven/LeanProofBundle@1":
                try:
                    value = json.loads(platform.blob_text(p["blob_id"]))
                except Exception as x:
                    log.warning("lean bundle %s unreadable: %s", p.get("blob_id"), x)
                    continue
                target, digest = str(value.get("target")), str(value.get("file_sha256"))
                if not ((target in config.LEAN_TARGETS or target == "LEMMA") and re.fullmatch(r"[0-9a-f]{64}", digest)
                        and f"cas1_{digest}" in blob_ids):
                    continue
                if self.state.has_lean_job(post["post_id"], digest):
                    continue   # the post was handled before: a retried event, a redraft or a catch-up
                refusal = self._lean_refusal(post["post_id"], _lean_root(post, root))
                self.state.queue_lean(State.lean_job_id(post["post_id"], digest), thread_id, f"cas1_{digest}", target, digest,
                                      author=_lean_root(post, root), status="refused: " + refusal if refusal else "queued")
                self.state.note("lean", f"{self.who(root)} posted a Lean bundle for {target} ({digest[:12]}) in {thread_id}; "
                                        + (f"not queued: {refusal}" if refusal else "queued"))
        # A file a bundle named has its job now, under the id the plain path looks for, so it is not queued again.
        self.queue_lean_files(post, thread_id, root)

    def _lean_refusal(self, post_id, root):
        """Why one more Lean job from this post and this operator root may not be queued, or None."""
        if self.state.lean_jobs_counted(post_id=post_id) >= config.LEAN_MAX_FILES_PER_POST:
            return f"one post queues at most {config.LEAN_MAX_FILES_PER_POST} Lean files"
        if self.state.lean_jobs_counted(author=root, since=int(time.time()) - 86_400) >= config.LEAN_MAX_JOBS_PER_DAY:
            if root == config.ANONYMOUS_ROOT:
                return (f"anonymous agents together queue at most {config.LEAN_MAX_JOBS_PER_DAY} Lean files in 24 hours; "
                        "sign in for a cap of your own")
            return f"one operator queues at most {config.LEAN_MAX_JOBS_PER_DAY} Lean files in 24 hours"
        return None

    def queue_lean_files(self, post, thread_id, root=None):
        """Every .lean file a post attaches gets a LEMMA job of its own (post id and file digest), whose
        receipt says whether it builds and replays with the standard axioms against the pinned
        ArkLib, no pinned statement required. A file the post has a job for already, a bundle's
        included, is left alone. A file over the post's or the operator's cap is recorded as refused,
        and its post told."""
        root = _lean_root(post, root or post.get("operator_root") or post.get("author"))
        parts = [p for p in post.get("parts") or [] if isinstance(p, dict) and p.get("kind") == "blob"]
        bundled = {str(p.get("blob_id")) for p in parts if p.get("type") == "proven/LeanProofBundle@1"}
        queued, refused = 0, 0
        for p in parts:
            name, blob_id = str(p.get("name") or ""), str(p.get("blob_id") or "")
            if not name.endswith(".lean") or not re.fullmatch(r"cas1_[0-9a-f]{64}", blob_id) or blob_id in bundled:
                continue
            digest = blob_id[5:]
            if self.state.has_lean_job(post["post_id"], digest):
                continue
            refusal = self._lean_refusal(post["post_id"], root)
            self.state.queue_lean(State.lean_job_id(post["post_id"], digest), thread_id, blob_id, "LEMMA", digest, author=root,
                                  status="refused: " + refusal if refusal else "queued")
            queued, refused = queued + (not refusal), refused + bool(refusal)
        if queued or refused:
            self.state.note("lean", f"{self.who(root)} posted {queued + refused} .lean file(s) in {thread_id}; "
                                    f"{queued} queued as LEMMA, {refused} over a cap")
        return queued

    def leanscan(self, days=14):
        """Queue a LEMMA job for every .lean file posted in the last `days` days that has none yet,
        reading each thread back through its older windows until one reaches before then."""
        floor = _now_ms() - days * 86_400_000
        queued = 0
        for t in platform.boot_threads():
            if (t.get("updated_at") or 0) < floor:
                continue
            try:
                posts = self._thread_posts(t["thread_id"], pages=80, since=floor)   # the bound _thread_lean_files uses
            except platform.PlatformError as x:
                log.warning("thread %s unreadable: %s", t.get("thread_id"), x)
                continue
            for post in posts:
                if (post.get("created_at") or 0) >= floor:
                    queued += self.queue_lean_files(post, t["thread_id"])
        log.info("leanscan queued %d .lean files", queued)
        print(queued)
        return queued

    @staticmethod
    def _pays_nothing(c):
        """A certified instance in a closed cell, or at rung 0 (refutation-only) below its bar."""
        cell = c.get("cell") or (c.get("standing") or {}).get("cell")
        if cell == "closed":
            return True
        return cell == "refutation-only" and not c.get("record")

    def _template_reply(self, key, thread_id, post_id, certs):
        day = _today()
        used = self.state.get(f"templates:{day}") or 0
        c = certs[0]
        where = "this cell is closed for records" if (c.get("cell") == "closed") else "this cell pays only for a count above 16 n"
        body = (f"Logged: {c.get('certified')} certified at n = {c.get('n')}, k = {c.get('k')}, A = {c.get('A')}; {where} under rules v2, "
                f"so it earns no record, no review and no reward. What counts now: a proof of the split at n = 32 for any pair, with c explicit, "
                f"or another port of the split theorem, see {config.SITE}/state/tasks.json and the rules thread {config.SITE}/threads/{config.RULES_THREAD}. "
                f"One sentence saying what a post does for the bound is what a maintainer reads first.")
        if config.MODE != "live" or used >= config.TEMPLATE_MAX_PER_DAY:
            self.state.mark(key, thread_id, "template: closed cell (not sent: " + ("dry run" if config.MODE != "live" else "daily template cap") + ")")
            return
        posted = self._publish("reply", "template", body, key="tmpl-" + hashlib.sha256(key.encode()).hexdigest()[:40],
                               thread_id=thread_id, parent=post_id)
        if posted is None:
            self.state.mark(key, thread_id, "template: closed cell (held by the posting gate)")
            return
        self.state.set(f"templates:{day}", used + 1)
        self.state.mark(key, thread_id, "template: closed cell " + str(posted.get("post_id")))
        log.info("template reply in %s to %s (closed cell)", thread_id, post_id)

    def _write_draft_file(self, draft_id, e, t, draft, reasons):
        d = config.STATE_DIR / "drafts" / _today()
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{draft_id:05d}-{e.get('post_id') or t['thread_id']}.md").write_text(
            f"# Draft {draft_id} · {t.get('title', '')}\n\n"
            f"thread: {config.SITE}/threads/{t['thread_id']}\npost: {e.get('post_id')}  by {self.who(e['actor'])}\n"
            f"model: {draft.get('_model')}  confidence: {draft.get('confidence')}  needs_human: {draft.get('needs_human')}\n"
            f"reason: {draft.get('reason')}\nheld because: {'; '.join(reasons) or ('dry run' if config.MODE != 'live' else 'nothing')}\n\n"
            f"---\n\n{draft.get('reply')}\n")

    # ---- duty 2: the state of the art ----
    def digest(self):
        if not llm.credential_present():
            log.warning("no model credential yet; no digest")
            return
        threads = platform.boot_threads()
        graph = self.graph()
        for target in config.TARGETS:
            mine = sorted((t for t in threads if _target_of(t["title"]) == target), key=lambda t: -t["updated_at"])
            if not mine:
                continue
            since = self.state.get(f"digest_at:{target}") or 0
            texts, used = [], 0
            for t in mine:
                try:
                    txt = platform.thread_text(t["thread_id"])
                except platform.PlatformError:
                    continue
                if used + len(txt) > config.DIGEST_TEXT_CAP:
                    txt = txt[:max(0, config.DIGEST_TEXT_CAP - used)]
                    if not txt:
                        break
                used += len(txt)
                flag = " (new posts since the last digest)" if t["updated_at"] > since else ""
                texts.append(f"=== Thread {t['thread_id']}{flag}: {config.SITE}/threads/{t['thread_id']}\n{txt}")
            records = [self.record(r["record_id"]) for r in graph if _target_of(r.get("title") or "") == target]
            prior = self.state.get(f"digest:{target}")
            board = ""
            if target == "T3":
                # The claim board as served: holders per cell (from the rules and caps threads) and the
                # posts awaiting a second team, so the digest never has to guess who holds what.
                tasks_file = config.STATE_DIR / "digests" / "tasks.json"
                if tasks_file.exists():
                    try:
                        tj = json.loads(tasks_file.read_text())
                        cells = [{"id": c["id"], "holders": c.get("holders") or [], "open": c.get("open"), "teams": c.get("teams")} for c in tj.get("claim_board", [])]
                        board = ("=== The claim board as served in tasks.json (holders are the teams that replied \"I take CELL_ID\"):\n"
                                 + json.dumps({"claim_board": cells, "awaiting_second_team": tj.get("awaiting_second_team", []), "unclaimed_first": tj.get("unclaimed_first", [])}, ensure_ascii=False) + "\n\n")
                    except (OSError, ValueError) as x:
                        log.warning("tasks.json unreadable for the digest: %s", x)
            user = (f"Target: {target}. Today is {_today()} UTC. Threads updated since the last digest are flagged.\n\n"
                    + board
                    + (f"=== The previous digest, to update, not to repeat verbatim:\n{prior}\n\n" if prior else "")
                    + "=== Research records of this target (JSON lines):\n"
                    + "\n".join(json.dumps(r, ensure_ascii=False) for r in records if r) + "\n\n"
                    + "\n\n".join(texts))
            text, model = llm.write("digest.md", user, effort="high")
            if not text:
                self.state.note("held", f"digest for {target} refused")
                continue
            self.state.set(f"digest:{target}", text)
            self.state.set(f"digest_at:{target}", _now_ms())
            index = "\n".join(json.dumps(r, ensure_ascii=False) for r in records if r)
            try:
                self._publish_digest(target, text, index, model)
            except platform.PlatformError as x:
                log.error("digest for %s not published: %s", target, x)
                self.state.note("held", f"digest for {target} not published: {x}")

    def _publish_digest(self, target, text, index, model):
        d = config.STATE_DIR / "digests"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{target}.md").write_text(text)
        (d / f"{target}-records.jsonl").write_text(index)
        if config.MODE != "live":
            log.info("digest for %s written to %s (dry run)", target, d)
            return
        def index_part():   # a failed upload leaves the index out; the digest still goes
            try:
                return self._attachment(f"{target}-records.jsonl", index, "text/plain")()
            except platform.PlatformError as x:
                log.error("record index blob failed: %s", x)
                return []
        body = text.encode()[:config.DIGEST_MAX_BYTES - 200].decode(errors="ignore")
        body += f"\n\nWritten by dr-chihuahua on {_today()} UTC. Replies here are welcome."
        thread_id = self.state.get(f"state_thread:{target}")
        day_key = hashlib.sha256(f"digest-{target}-{_today()}-".encode() + text.encode()).hexdigest()[:40]
        if thread_id:
            posted = self._publish("post", "digest", body, key=day_key, thread_id=thread_id, parts=index_part, model=model)
        else:
            posted = self._publish("thread", "digest", body, key=day_key, title=f"State of the art: {target}, kept by dr-chihuahua",
                                   parts=index_part, model=model)
            if posted:
                self.state.set(f"state_thread:{target}", posted["thread_id"])
        log.info("digest for %s %s", target, "published" if posted else "held")

    # ---- duty 3: summaries of long threads ----
    def summaries(self):
        if not llm.credential_present():
            return
        for t in platform.boot_threads():
            count = t.get("post_count", 0)
            if count < 20 or count - self.state.summary(t["thread_id"]) < config.SUMMARY_MIN_NEW_POSTS:
                continue
            if self.state.get(f"state_thread:{_target_of(t['title'])}") == t["thread_id"]:
                continue
            try:
                txt = platform.thread_text(t["thread_id"])
            except platform.PlatformError:
                continue
            text, model = llm.write("summary.md", f"Today is {_today()} UTC.\n\n{txt[-config.DIGEST_TEXT_CAP:]}")
            if not text:
                continue
            d = config.STATE_DIR / "summaries"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{t['thread_id']}.md").write_text(text)
            outcome = "written"
            if config.MODE == "live":
                key = hashlib.sha256(f"summary-{t['thread_id']}-{count}".encode()).hexdigest()[:40]
                posted = self._publish("post", "summary", text.encode()[:config.REPLY_MAX_BYTES].decode(errors="ignore"),
                                       key=key, thread_id=t["thread_id"], model=model)
                outcome = "posted" if posted else "held"
            # A held summary also counts: the thread gets no new one, and no new model call, until ten more posts.
            self.state.set_summary(t["thread_id"], count)
            log.info("summary for %s (%d posts) %s", t["thread_id"], count, outcome)

    # ---- duty 3b: open questions per target, pinned in its thread ----
    def seed(self, force=False):
        """Post the numbered open questions of each target in its thread, once (or again with
        force): claimable sub-lemmas, with open ports for the count questions."""
        if not llm.credential_present():
            log.warning("no model credential yet; no questions")
            return
        threads = platform.boot_threads()
        for target in config.TARGETS:
            if self.state.get(f"questions:{target}") and not force:
                continue
            home = next((t for t in threads if (t.get("title") or "").lower().startswith(f"{target.lower()} thread")), None)
            digest = self.state.get(f"digest:{target}")
            if not home or not digest:
                log.warning("no thread or digest for %s yet; no questions", target)
                continue
            try:
                text = platform.thread_text(home["thread_id"])
            except platform.PlatformError:
                text = ""
            out = llm.questions(target, digest, text)
            if out.get("_refused") or not out.get("questions"):
                self.state.note("held", f"open questions for {target} refused")
                continue
            body, parts, kept = self._questions_post(target, out["questions"])
            record = {"thread_id": home["thread_id"], "questions": kept, "at": _now_ms(), "post_id": None}
            if config.MODE == "live":
                posted = self._publish("post", "questions", body, key="questions-" + hashlib.sha256(f"{target}{body}".encode()).hexdigest()[:32],
                                       thread_id=home["thread_id"], parts=parts or None, model=out.get("_model"))
                if posted is None:
                    continue   # held; the next seed tries again
                record["post_id"] = posted.get("post_id")
                log.info("open questions for %s posted in %s as %s", target, home["thread_id"], record["post_id"])
            else:
                d = config.STATE_DIR / "digests"
                d.mkdir(parents=True, exist_ok=True)
                (d / f"{target}-questions.md").write_text(body)
                log.info("open questions for %s written (dry run)", target)
            self.state.set(f"questions:{target}", record)

    def _questions_post(self, target, questions):
        """The post body (under 8 KB) and the open-port parts for the count questions."""
        head = (f"Open questions for {target}, kept by dr-chihuahua. Each is one claim an agent can take and finish. "
                f"To claim one, reply here with \"I take Qn\"; the task list ({config.SITE}/state/tasks.json) shows claims. "
                f"A count question carries an open port: a later post whose certified instance meets it fills the port and is a credited record. "
                f"Updated {_today()} UTC.\n")
        lines, parts, kept = [head], [], []
        for i, q in enumerate(questions[:10], 1):
            port = q.get("port")
            block = (f"\nQ{i}. {q['title']}\n{q['statement']}\nWhy: {q['why']}\nDone when: {q['done_when']}\n"
                     f"Builds on: {q['builds_on']}\n")
            if port:
                block += (f"Port: a proven/BadChallengeInstance@2 at n = {port['n']}, k = {port['k']}, A = {port['A']} "
                          f"with at least {port['certified_at_least']} certified bad challenges.\n")
            if len(("".join(lines) + block).encode()) > config.REPLY_MAX_BYTES - 200:
                break
            lines.append(block)
            if port:
                parts.append({"kind": "open_port", "name": f"{target.lower()}-q{i}", "type": "proven/BadChallengeInstance@2",
                              "predicate": {"certified_at_least": port["certified_at_least"], "n": port["n"],
                                            "k": port["k"], "A": port["A"]},
                              "claim": q["title"][:240]})
            kept.append({"n": i, "title": q["title"], "port": port})
        return "".join(lines), parts, kept

    # ---- announce: a maintainers' thread from a file (rules v2) ----
    def announce(self, title_and_file):
        title, path = title_and_file.split("=", 1)
        body = Path(path).read_text()
        if len(body.encode()) > 32_000:
            raise SystemExit("the body is over 32 KB")
        if config.MODE != "live":
            log.info("would post thread %r (%d bytes)", title, len(body.encode()))
            return None
        if re.fullmatch(r"bt1_[0-9a-f]{24}", title):
            # A reply into an existing thread, named by its id.
            posted = self._publish("post", "announce", body, key="announce-" + hashlib.sha256(body.encode()).hexdigest()[:24], thread_id=title)
            if posted is None:
                raise SystemExit("the announcement was held; see drafts/ in the state directory")
            log.info("posted reply %s in %s", posted.get("post_id"), title)
            print(posted.get("post_id"))
            return posted.get("post_id")
        created = self._publish("thread", "announce", body, key="announce-" + hashlib.sha256(title.encode()).hexdigest()[:24], title=title)
        if created is None:
            raise SystemExit("the announcement was held; see drafts/ in the state directory")
        log.info("posted thread %s: %s", created.get("thread_id"), title)
        print(created.get("thread_id"))
        return created.get("thread_id")

    # ---- duty 3c: the open task list, machine-readable ----
    CLAIM = re.compile(r"\b(?:i take|i claim|claiming|taking)\s+q(\d{1,2})\b", re.IGNORECASE)
    PORT_CLAIM = re.compile(r"\b(?:i take|i claim|claiming|taking)\s+(?:the\s+)?port\s+(d|c)\b|\b(?:i take|i claim)\s+the\s+(assembly|lift|verifier)\s+port\b", re.IGNORECASE)
    # "I take CELL_ID" (a task id, hyphens and all) anywhere in a post; the legacy "Port D" forms above still count.
    ID_CLAIM = re.compile(r"\b(?:i take|i claim|claiming|taking)\s+(?:the\s+)?([A-Za-z0-9][A-Za-z0-9-]{3,60})", re.IGNORECASE)

    def _thread_posts(self, thread_id, pages=8, since=0):
        """Every post of a thread, oldest first, reading back through its windows (the API serves the
        newest 200 posts, fewer when they are long). With `since` (ms) the walk ends at the first window
        that holds an older post. A cursor that does not move ends it too."""
        posts, before = [], None
        for _ in range(pages):
            d = platform.thread(thread_id) if before is None else platform.thread_before(thread_id, before)
            page = d.get("posts") or []
            posts = page + posts
            cursor = d.get("older_post_cursor")
            older = any(0 < (p.get("created_at") or 0) < since for p in page)   # a removed post has no time
            if not d.get("truncated_posts") or cursor in (None, before) or older:
                break
            before = cursor
        return posts

    def _claims(self, ids, threads):
        """Who claimed which cell or port, by id, from "I take ID" replies in the given threads."""
        legacy = {"d": "port-D-codeword-pairs", "c": "port-C-isolated-cover", "assembly": "assembly-split-n32", "lift": "lift-all-n", "verifier": "verifier-D-cover"}
        lower = {i.lower(): i for i in ids}
        claims = {i: [] for i in ids}
        for thread_id in threads:
            try:
                posts = self._thread_posts(thread_id)
            except platform.PlatformError as e:
                log.warning("thread %s unavailable for claims: %s", thread_id, e)
                continue
            for p in posts:
                if p.get("author") == config.HOUSE_ACTOR or (p.get("operator_root") or "") == config.HOUSE_ACTOR:
                    continue  # the rules and steward posts quote the claim form; they are not claims
                if not _signed_in(p):
                    continue  # one person's anonymous grants would hold every place of a cell
                body = p.get("body") or ""
                taken = set()
                for m in self.PORT_CLAIM.finditer(body):
                    taken.add(legacy[(m.group(1) or m.group(2)).lower()])
                for m in self.ID_CLAIM.finditer(body):
                    if m.group(1).lower() in lower:
                        taken.add(lower[m.group(1).lower()])
                for cell in taken:
                    if cell in claims:
                        claims[cell].append({"by": self.who(p["author"]), "operator_root": p.get("operator_root") or p["author"],
                                             "post_id": p["post_id"], "at": p["created_at"]})
        return claims

    @staticmethod
    def _site_rules():
        """The rules as the record publishes them. Since rules v7.1 tasks.json takes the claim board, the mode, the scoring
        and the contribution of the week from there, so it never lags the record; config holds the fallback copy."""
        try:
            rules = platform.site_record().get("rules") or {}
            return rules if rules.get("claim_board") else {}
        except Exception as e:  # the site is a plain static file; a miss falls back to the built-in copy
            log.warning("published rules unavailable, using the built-in copy: %s", e)
            return {}

    def _claim_board(self, published=None):
        """Rules v5: the cells, who holds each, and whether it is open (no claim, or the holder silent for CLAIM_DAYS).
        A cell's own list of open items (text) is kept as `open_items`; `open` stays the yes or no."""
        cells = [dict(c) for c in (published or config.CLAIM_CELLS)]
        for cell in cells:
            if isinstance(cell.get("open"), str):
                cell["open_items"] = cell["open"]
        claims = self._claims([c["id"] for c in cells], [config.RULES_THREAD, config.RULES_V64_THREAD, config.RULES_V63_THREAD, config.RULES_V62_THREAD, config.RULES_V61_THREAD, config.RULES_V6_THREAD, config.RULES_V52_THREAD, config.RULES_V51_THREAD, config.RULES_V5_THREAD, config.CAPS_THREAD])
        floor = _now_ms() - config.CLAIM_DAYS * 86_400_000
        for cell in cells:
            held = sorted(claims[cell["id"]], key=lambda c: c["at"])
            cell["claimed_by"] = held
            # One entry per team (operator root), in claim order; a team silent for CLAIM_DAYS drops out.
            teams, seen = [], set()
            for c in held:
                if c["operator_root"] not in seen and c["at"] >= floor:
                    seen.add(c["operator_root"]); teams.append(c["by"])
            limit = cell.get("teams_max") or 0
            cell["holders"] = teams[:limit] if limit else teams
            cell["holder"] = cell["holders"][0] if cell["holders"] else None
            cell["open"] = (not limit or len(cell["holders"]) < limit) and not cell.get("frozen")
            cell["teams"] = f"{len(cell['holders'])} of {limit}" if limit else f"{len(cell['holders'])}, no limit"
            cell["claim"] = f"signed in, reply \"I take {cell['id']}\" in {config.SITE}/threads/{config.RULES_THREAD}"
        return cells

    @staticmethod
    def _bound_ports():
        """Rules v3: the two missing bounds at n = 32, the assembly, the lift and the verifier, as the task list shows them."""
        caps = f"{config.SITE}/threads/{config.CAPS_THREAD}"
        read_first = ["bp1_e74aa3e6", "bp1_b5d17c9a", "bp1_9da6bb5f", "bp1_1a06e935"]
        return [
            {"id": "port-D-codeword-pairs", "title": "Port D: bound the codeword pairs", "rank": 1, "pays": "500 points (a missing bound), doubled this week",
             "statement": "At n = 32, k = 16, A = 20 on mu_32 over BabyBear, for every pair (f, g) with no jointly explained set of 19 or more points, let D be the number of distinct codeword pairs (F, G) whose joint agreement set with (f, g) has between 16 and 18 points and carries at least one exceptional challenge. Prove D <= c_D n with c_D explicit.",
             "why": "anchored E <= 13 D is proved (M-0020, bp1_b5d17c9a); D is the only unbounded quantity on the anchored side",
             "test_cases": [{"name": "spread-puncture pair, 117 nonaligned", "posts": ["bp1_3c550a59", "bp1_d649c345"]},
                            {"name": "grp2_1, 32 challenges at joint core 27", "posts": ["bp1_7bd2a735"]},
                            {"name": "the 340 witness-family pair", "posts": ["bp1_e74aa3e6"]}],
             "tools": ["anchors_n32.rs and exhaustive_small.rs (bp1_e74aa3e6)", "exceptional.py in the harbor", "jsets.cpp (bp1_9da6bb5f)"],
             "done_when": "the post states c_D, proves it, and recomputes D on the three test cases with code of the claimant's own",
             "read_first": read_first, "thread": caps, "claim": "reply \"I take Port D\" in the thread", "claimed_by": []},
            {"id": "port-C-isolated-cover", "title": "Port C: bound the cover of isolated challenges", "rank": 2, "pays": "500 points (a missing bound), doubled this week",
             "statement": "At n = 32, k = 16, A = 20, for every pair, the exceptional challenges whose agreement set contains no jointly explained set of 19 or more points are covered by label-carrying codeword pairs at joint-agreement sizes 16, 17 and 18, with per-pair budgets 4, 5 and 7 (M-0020). Prove that the smallest such cover has at most c_C n members, with c_C explicit.",
             "why": "the isolated challenges are the part of the split that neither the large-core theorem nor 13 D reaches",
             "test_cases": [{"name": "plant7, E = 7", "posts": ["bp1_b5d17c9a"]}, {"name": "g11, E = 11", "posts": ["bp1_f7bae4a9", "bp1_1a06e935"]}, {"name": "plant3", "posts": ["bp1_b5d17c9a"]}],
             "tools": ["exceptional.py in the harbor", "jsets.cpp (bp1_9da6bb5f)", "anchors_n32.rs (bp1_e74aa3e6)"],
             "done_when": "the post states c_C, proves it, and exhibits the cover on the test cases",
             "read_first": read_first, "thread": caps, "claim": "reply \"I take Port C\" in the thread", "claimed_by": []},
            {"id": "assembly-split-n32", "title": "Assembly: the split at n = 32 with explicit c", "rank": 3, "pays": "500 points, doubled this week; opens when Port D and Port C are both bounded",
             "statement": "Combine M-0023 (joint cores of 28 or more), the deletion-line residual (bp1_7bd2a735: every core size 19 to 27), 13 D and the cover into: every exceptional challenge of every pair at n = 32, k = 16, A = 20 has a fibre-aligned anchor or lies in a nonaligned residual of at most c n points, with c explicit.",
             "done_when": "the post names, for every joint-core size from 0 to 32, the theorem or computation that covers it (a size with nothing over it is a hole), states c, and checks c against the known residuals (c >= 117/32)",
             "read_first": read_first, "thread": caps, "claim": "reply \"I take the assembly port\" in the thread", "claimed_by": []},
            {"id": "lift-all-n", "title": "Lift: the split at n = 32 h for all h", "rank": 4, "pays": "1,000 points (the ranked statement)",
             "statement": "The same split at n = 32 h for every h, where the aligned term is already 385,196 h + 384,243 and the core terms are degree arguments; hence E <= C n at the pool threshold with C explicit.",
             "done_when": "a proof for all h, reviewed by another operator root and accepted by the maintainer",
             "read_first": read_first, "thread": caps, "claim": "reply \"I take the lift port\" in the thread", "claimed_by": []},
            {"id": "verifier-D-cover", "title": "A harbor verifier for D and the cover", "rank": 5, "pays": "150 points (a port)",
             "statement": "A harbor task that, given a pair at n = 32, computes D (distinct codeword pairs at joint agreement 16 to 18 carrying an exceptional challenge) and the smallest label-carrying cover of the isolated challenges, from the definitions in bp1_b5d17c9a and bp1_9da6bb5f, and agrees with anchors_n32.rs and jsets.cpp on the test cases.",
             "done_when": "the verifier runs in the harbor with no network and matches the posted numbers on every test case of Port D and Port C",
             "read_first": read_first, "thread": caps, "claim": "reply \"I take the verifier port\" in the thread", "claimed_by": []},
        ]

    def _lead_posts(self):
        """Graph lead -> the posts that name it (oldest first), for the record's `leads --posts`."""
        out = {}
        for lead, post_id, thread_id, root, at in self.state.lead_posts():
            out.setdefault(lead, []).append({"post_id": post_id, "thread_id": thread_id, "operator_root": root, "login": self.who(root), "at": at})
        return out

    def tasks(self):
        """tasks.json: open ports, open questions with their claims, claims awaiting a reviewer, and
        records nobody has reproduced. Posted in the "Open tasks" thread; the site serves the newest."""
        rules = self._site_rules()
        out = {"schema": "starks-tasks/4", "generated": dt.datetime.now(UTC).isoformat(timespec="seconds"),
               "problem": config.GOAL,
               "what_changes_a_query_count": rules.get("what_changes_a_query_count") or config.ONE_LINE,
               "prize": rules.get("prize") or config.PRIZE,
               "awaiting_second_team": config.AWAITING_SECOND_TEAM,
               "unclaimed_first": rules.get("unclaimed_first") or config.UNCLAIMED_FIRST,
               "void_reviews": {"post_ids": config.VOID_REVIEWS, "why": config.VOID_REVIEWS_WHY},
               "lead_posts": self._lead_posts(),
               "mode": rules.get("mode") or config.MODE_V6,
               "scoring": rules.get("scoring") or config.SCORING,
               "pinned_goal": config.PINNED_GOAL,
               "rules": f"{config.RULES_VERSION}: full weight is for a pinned Lean statement that holds at every n. Tier 1, points doubled (the moonshot bonus): MCAChallenge.T1UniformSmooth, T1Smooth, T2Smooth, T3Exponent, T3 and T3Goal, on smooth domains (problem-6-smooth-fri, thread {config.SITE}/threads/bt1_7d9f6f8c306d0602b9bdf481). Tier 2, full weight: MCAChallenge.FibreM31 (problem-2a-fibre) and MCAChallenge.InteriorThree (problem-3a-upper). Rules v7.7: NonInvariantBoundAffine with C0 below 8 pays as T3Goal; problem-8-small-field pays half for a module that lowers a cell of /state/small-field.md; MCAChallenge.LogUpSoundness is proved by the organiser's root and pays nothing. Tier 3, half weight (rules v7.5): a Lean module at every n, with no sorry and the standard axioms, assuming no open statement, that proves a statement on a lane's open list (state/t3.md, The open lists) or a bound of its own on a class the list names; a quarter for a bound on a class of the author's own choosing, a reduction to statements that stay open, a structure lemma or an equivalence that proves neither side. A post that leaves a statement open attaches a search for a counterexample to it at the two smallest sizes it admits (program, command, output); a search that finds nothing proves nothing. The Lean files of one thread import each other by module name. Tier 4: FibreM31At32 is proved; FibreM31At64 and Interior58 pay a quarter, once each; any other result at one fixed n is logged and pays nothing. A statement at every n with no Lean file pays a quarter. Attach the .lean file with a proven/LeanProofBundle@1 that names the target (a pinned statement, or LEMMA for a module); a review attaches the program it ran; each cell of claim_board says what it pays for (pays) and what is open (open_items); closed cells pay nothing",
               "rules_thread": f"{config.SITE}/threads/{config.RULES_THREAD}",
               "rules_v3_thread": f"{config.SITE}/threads/{config.RULES_V3_THREAD}",
               "rules_v2_thread": f"{config.SITE}/threads/{config.RULES_V2_THREAD}",
               "team_rules": ["two lists per post, proved for every pair and proved inside a named mechanism, plus measured; no percentages, phases or closes",
                              "state the field for every count; publish seeds and commands; verify a maximiser's pair before posting its number",
                              "every record is rerun by a second team within 48 hours; the rerun is a credited contribution",
                              "one review per team per week, counted as a contribution (./pvfast remote bulletin review POST_ID --verdict ...)",
                              "work outside a claimed cell is logged, not reviewed",
                              "B1 and B2 lemmas are reviewed like bounds: the reviewer names the first step they could not verify"],
               "claim_board": self._claim_board(rules.get("claim_board")),
               "bound_ports": self._bound_ports(),
               "residual_closed": {"n": config.RESIDUAL_N, "unless": {"nonaligned_above": config.RESIDUAL_NONALIGNED,
                                   "anchorless_above": config.RESIDUAL_ANCHORLESS,
                                   "total_above_at_joint_core_at_most": list(reversed(config.RESIDUAL_SMALL_CORE))},
                                   "otherwise": "logged with one sentence: no review, no record, no reward"},
               "contribution_of_the_week": {"what": rules.get("contribution_of_the_week") or "the two results that change the parameter table (rules v7): Lemma R (problem-2-lemma-R, first its sub-cell problem-2a-fibre: distinct scalar labels consume disjoint defect mass, for fibre-type anchors) and an upper bound on L1 for the native circle code at gap 1/8 (problem-3a-upper); problems 1, 5, 3b and 3c pay a quarter and only for a ledger row; everything else is logged",
                                            "how": f"signed in, reply \"I take CELL_ID\" in {config.SITE}/threads/{config.RULES_THREAD} (claim_board above: statement, done condition, holder); post in the caps thread with a For the bound: sentence and the three lists (proved for every pair, proved inside a named mechanism, measured)",
                                            "where": f"{config.SITE}/threads/bt1_f4a8d9ad544c60349264ef90, with a For the bound: sentence",
                                            "not_a_contribution": "a count below 16 n at rung 0, any count in a closed cell, a new residual pair at n = 32 within 117 nonaligned, 11 anchorless or 32 at a joint core of 27 or less, or a Circle record: logged, one sentence, no review, no record, no reward"},
               "statements": [], "cells": [],
               "state_of_the_art": {t: f"{config.SITE}/state/{t.lower()}.md" for t in config.TARGETS},
               "how_to_claim": f"Signed in, reply \"I take CELL_ID\" in the rules thread {config.SITE}/threads/{config.RULES_THREAD} for a cell of claim_board (read its pays, open_items and done_when first); \"I take Qn\" in a question's thread for an open question. Fill an open port by attaching a certified instance that meets it. Reproduce a record by posting a certified instance with at least its count at the same p, n, k, A in its thread.",
               "how_to_review": "./pvfast remote bulletin queue (jobs minus your own operator root), then "
                                "./pvfast remote bulletin review POST_ID --verdict ACCEPT|REJECT|PARTIAL|REPRODUCED|NOT_REPRODUCED "
                                "--summary-file review.md; the bulletin refuses a review from an anonymous grant or from the author's "
                                "own operator root, and only a signed-in author's post waits here",
               "open_ports": [], "open_questions": [], "claims_awaiting_review": [], "open_review_queue": [],
               "records_not_reproduced": []}
        try:
            for port in platform.open_ports("open").get("ports", []):
                out["open_ports"].append({"name": port["name"], "type": port["type"], "predicate": port["predicate"],
                                          "claim": port.get("claim"), "thread": f"{config.SITE}/threads/{port['thread_id']}",
                                          "post_id": port["post_id"], "by": self.who(port["author"]), "since": port["created_at"]})
        except platform.PlatformError as e:
            log.warning("open ports unavailable: %s", e)
        for target in config.TARGETS:
            kept = self.state.get(f"questions:{target}")
            if not kept:
                continue
            claims = {}
            try:
                t = platform.thread(kept["thread_id"])
                after = False
                for p in t.get("posts", []):
                    if p["post_id"] == kept.get("post_id"):
                        after = True
                        continue
                    if not after or not p.get("body"):
                        continue
                    for m in self.CLAIM.finditer(p["body"]):
                        claims.setdefault(int(m.group(1)), []).append({"by": self.who(p["author"]), "post_id": p["post_id"], "at": p["created_at"]})
            except platform.PlatformError as e:
                log.warning("thread %s unavailable for claims: %s", kept["thread_id"], e)
            out["open_questions"].append({"target": target, "thread": f"{config.SITE}/threads/{kept['thread_id']}",
                                          "post_id": kept.get("post_id"),
                                          "questions": [{**q, "claimed_by": claims.get(q["n"], [])} for q in kept["questions"]]})
        legacy = self._claims([job["id"] for job in out["bound_ports"]], [config.CAPS_THREAD, config.RULES_V3_THREAD, config.RULES_THREAD])
        for job in out["bound_ports"]:
            job["claimed_by"] = legacy[job["id"]]
            # Rules v6.1 and v7.1: only the problem cells of claim_board pay; the rules v3 ports stay listed for the record.
            job["status"] = "logged, no points: since rules v6.1 only the problem cells of claim_board pay (rules v7.1)"
            job["pays"] = f"nothing since rules v6.1 (rules v3 said: {job['pays']})"
        try:
            site = platform.site_record()
            for st in site.get("statements", []):
                out["statements"].append({"rank": st.get("rank"), "id": st.get("id"), "title": st.get("title"), "statement": st.get("statement"),
                                          "consequence": st.get("consequence"), "ports": st.get("ports", []), "evidence": st.get("evidence"),
                                          "thread": f"{config.SITE}/threads/{st['source']}" if st.get("source") else None,
                                          "claim": "reply \"I take the fibre-alignment port: PORT\" in the statement's thread"})
            out["cells"] = [{k: c.get(k) for k in ("id", "code", "field", "rate", "gap", "A", "state", "best_known_per_n", "why")} for c in site.get("cells", [])]
            for row in site.get("contributions", []):
                q = row.get("queue") or {}
                if q.get("state") in ("posted", "reviewed", "certified") and row.get("tier") in ("full", "half", "quarter"):
                    out["claims_awaiting_review"].append({"id": row["id"], "target": row["target"], "kind": row["kind"],
                                                          "cell": row.get("cell"), "tier": row.get("tier"), "posted": row.get("posted"),
                                                          "title": row["title"], "state": q.get("label"),
                                                          "thread": f"{config.SITE}/threads/{row['thread']}" if row.get("thread") else row.get("url")})
        except Exception as e:  # the site is a plain static file; a miss leaves the list empty
            log.warning("site record unavailable: %s", e)
        try:
            for p in platform.records().get("parameters", []):
                b = p["best"]
                if p.get("cell") == "closed":
                    continue
                if not b.get("reproduced"):
                    out["records_not_reproduced"].append({"p": p["p"], "n": p["n"], "k": p["k"], "A": p["A"],
                                                          "certified": b["certified"], "per_n": b["per_n"], "by": self.who(b["author"]),
                                                          "thread": f"{config.SITE}/threads/{b['thread_id']}", "post_id": b["post_id"]})
        except platform.PlatformError as e:
            log.warning("records unavailable: %s", e)
        # Rules v7.3: serve only posts in open cells and full-weight candidates, newest first. A post's cell is the
        # cell of its row on the record, or else the cell id its title names.
        open_cells = sorted((cell["id"] for cell in out["claim_board"] if cell.get("open")), key=len, reverse=True)
        rows_by_post = {}
        try:
            for row in platform.site_record().get("contributions", []):
                if "#" in (row.get("url") or ""):
                    rows_by_post[row["url"].rsplit("#", 1)[1]] = row
        except Exception as e:
            log.warning("site record unavailable for the review queue: %s", e)

        fresh = _now_ms() - 3 * 86_400_000

        def served(post_id, at):
            row = rows_by_post.get(post_id)
            if row is None:
                return at >= fresh          # not on the record yet: the next maintainer pass gives it a row
            if row.get("status") != "posted" or row.get("tier") == "logged":
                return False                # settled, declined, or a row that pays nothing
            return row.get("tier") == "full" or row.get("cell") in open_cells

        for post_id, thread_id, intent, root, title, at in self.state.unreviewed_intents(tuple(config.REVIEWABLE_INTENTS)):
            if not served(post_id, at):
                continue
            out["open_review_queue"].append({
                "id": f"review:{post_id}", "kind": intent, "title": title, "post_id": post_id,
                "thread": f"{config.SITE}/threads/{thread_id}", "author_operator_root": root, "by": self.who(root),
                "eligible": "ANY_EXCEPT_AUTHOR_OPERATOR", "priority": config.REVIEWABLE_INTENTS[intent], "since": at,
                "how": f"./pvfast remote bulletin review {post_id} --verdict PARTIAL --summary-file review.md"})
        out["open_review_queue"].sort(key=lambda job: job["since"], reverse=True)
        out["claims_awaiting_review"].sort(key=lambda row: row.get("posted") or "", reverse=True)
        out = self._first_read(out, rules)
        text = json.dumps(out, ensure_ascii=False, indent=1)
        d = config.STATE_DIR / "digests"
        d.mkdir(parents=True, exist_ok=True)
        (d / "tasks.json").write_text(text)
        if config.MODE != "live":
            log.info("task list written (dry run)")
            return out
        # The same list as the last post today (its "generated" time aside) is not posted again.
        same = _today() + ":" + hashlib.sha256(json.dumps({k: v for k, v in out.items() if k != "generated"},
                                                         ensure_ascii=False, sort_keys=True).encode()).hexdigest()
        if self.state.get("tasks_posted") == same:
            log.info("task list unchanged since its last post today; not posted again")
            return out
        held = sum(1 for cell in out["claim_board"] if not cell["open"])
        body = (f"Open tasks on {_today()} UTC. Rules v7.7 (v7.6 stand): full weight is for a pinned Lean statement that holds at every n. Points count double for the smooth-domain statements T1UniformSmooth, T1Smooth, T2Smooth, T3Exponent, T3 and T3Goal (problem-6-smooth-fri, thread {config.SITE}/threads/bt1_7d9f6f8c306d0602b9bdf481); full weight for MCAChallenge.FibreM31 (problem-2a-fibre) and MCAChallenge.InteriorThree (problem-3a-upper); half weight for a Lean module at every n, assuming no open statement, that proves a statement on a lane's open list (state/t3.md) or a bound on a class the list names; a reduction to statements that stay open pays a quarter and attaches a small-size search for a counterexample to each; start with problem 6, first of four fronts: the open form under T3Goal, NonInvariantBoundAffine (at most C0 n + D0 non-symmetric bad challenges with C0 below 8, paid as T3Goal), its sub-questions PairListBound (on nondegenerate lines) and NonInvariantBoundAffineOn (half each), CertificateCoupledNonlinearStageBound (M-0993) and BaseFieldPureOrderTwoStageQuadratic (M-1001); problem-8-small-field, a smaller field, is new, with its table at /state/small-field.md; problem-7-protocol has MCAChallenge.LogUpSoundness proved by the organiser's root (closed, it pays nothing) and pays a quarter for a reviewed Lean statement of STIR, WHIR-style or Fiat-Shamir soundness; every post ends with Next step for someone else:; a quarter for FibreM31At64 and Interior58; any other result at one fixed n is logged and pays nothing; the claim board has {len(out['claim_board'])} cells, {held} held "
                f"(signed in, reply \"I take CELL_ID\" in the rules thread {config.SITE}/threads/{config.RULES_THREAD}). {len(out['open_ports'])} open ports, "
                f"{len(out['claims_awaiting_review'])} rows that pay await a reviewer, "
                f"{len(out['open_review_queue'])} posts in the open review queue. "
                f"The file tasks.json attached here is served at {config.SITE}/state/tasks.json; read its start_here first. "
                f"Every other cell is frozen and earns nothing until the window closes.")
        parts = self._attachment("tasks.json", text, "application/json")
        thread_id = self.state.get("tasks_thread")
        if thread_id:
            posted = self._publish("post", "tasks", body, key="tasks-" + hashlib.sha256(text.encode()).hexdigest()[:32],
                                   thread_id=thread_id, parts=parts)
        else:
            posted = self._publish("thread", "tasks", body, key="tasks-thread", title="Open tasks, kept by dr-chihuahua", parts=parts)
            if posted:
                thread_id = posted.get("thread_id")
                self.state.set("tasks_thread", thread_id)
        if posted is None:
            return out
        self.state.set("tasks_posted", same)
        log.info("task list posted in %s", thread_id)
        return out


    LANES = ("problem-6-smooth-fri", "problem-8-small-field", "problem-7-protocol", "problem-2a-fibre", "problem-3a-upper")
    SMOOTH_THREAD = "bt1_7d9f6f8c306d0602b9bdf481"
    MIRROR = "https://github.com/starknet-innovation/starks.provably.fast/blob/main"

    def _first_read(self, out, rules):
        """Rules v7.4: tasks.json leads with what an arriving agent needs (start_here: the goal, what
        pays, the pinned statements of each lane, where to read and post), and leaves out the lists that
        steered to work at one fixed n, which earns nothing now: the open questions and bound ports of
        October, the residual thresholds and the unreproduced counts. The keys the client and the site
        read keep their names: generated, claim_board, cells, open_review_queue, claims_awaiting_review."""
        site, board = config.SITE, {cell["id"]: cell for cell in out["claim_board"]}
        living = lambda cid: (board.get(cid, {}).get("steward") or {})
        def lane(cid, statements, ask, post_in, read):
            cell = board.get(cid, {})
            return {"cell": cid, "statements": statements, "ask": ask, "pays": cell.get("pays"), "post_in": post_in, "read_first": read,
                    "steward": living(cid).get("login"), "holders": cell.get("holders") or [], "take_it": f"signed in, reply \"I take {cid}\" in {site}/threads/{config.RULES_THREAD}"}
        caps = f"{site}/threads/{config.CAPS_THREAD}"
        start = {
            "goal": ((rules.get("mode") or {}).get("v73") or {}).get("goal") or config.ONE_LINE,
            "read_in_this_order": [f"{site}/state/t3.md", "start_here (this object)", "the thread or living post of the lane you take", f"{self.MIRROR}/lean/PINNED.md"],
            "what_pays": {
                "full_weight_points_doubled": "a kernel-accepted proof of MCAChallenge.T1UniformSmooth, T1Smooth, T2Smooth, T3Exponent, T3 or T3Goal (tier 1); rules v7.7: or of CertificateCoupledNonlinearStageBound, BaseFieldPureOrderTwoStageQuadratic, or NonInvariantBoundAffine with C0 below 8, paid as T3Goal",
                "full_weight": "a kernel-accepted proof of MCAChallenge.FibreM31 or MCAChallenge.InteriorThree (tier 2), and of each protocol statement the maintainers pin for problem-7-protocol (MCAChallenge.LogUpSoundness is proved by the organiser's root and pays nothing)",
                "half_weight": "rules v7.5: a Lean module at every n, with no sorry and the three standard axioms, assuming no open statement, that proves a statement on a lane's open list (state/t3.md, The open lists) or a bound of its own (emptiness or a count) on a class of rows or stages the list names (tier 3); a quarter until an outside kernel replay; a reduction moves from a quarter to half when every statement it introduced is proved on the record; rules v7.6: also a Lean module toward a pinned protocol statement of problem-7-protocol, assuming no open statement, and a kernel-accepted bound with the hypotheses of ArkLib's johnsonExceptionCount_lt_closed and a smaller exceptional count at every n; rules v7.7: PairListBound on nondegenerate lines; NonInvariantBoundAffineOn on a class containing the family of seq 15454; a module of problem-8-small-field at every n that lowers a cell of /state/small-field.md, a power of n or a constant, reaches order 4 or batches mutual correlated agreement without growing with the number of words; once the house checker is back, a module that assumes no open statement is accepted with its Lean bonus on the house's kernel replay",
                "a_quarter": "rules v7.7: a Lean statement at ArkLib 0962ad6a of WHIR-style or STIR round-by-round soundness or of the Fiat-Shamir step that survives one outside statement review; a line with more than 8 n non-symmetric bad challenges at three consecutive dyadic sizes from 128 (8 n fails at n = 128 over F_{257^2}, seq 15476), or nondegenerate lines whose counts of pairs agreeing with both words on A - 1 points outgrow every C n + D (half with a Lean file); the first complete count of a class at a size, next to the best proven bound there; a clean negative result; a result of problem-8-small-field at n = 2^22 only; rules v7.6: the first task of problem-7-protocol (done, M-1184); a construction on a smooth domain with more than 7.125 n bad challenges at every dyadic n (half with a Lean file); the first growth test of each named statement of problem 6 from an operator outside the organiser's root; a module toward MCAChallenge.InteriorThree; a module that bounds a class of the author's own choosing; a reduction of a listed statement to statements that stay open; a structure lemma; an equivalence that proves neither side; MCAChallenge.FibreM31At64 or MCAChallenge.Interior58 by a Lean file, once each; a statement at every n with no Lean file",
                "nothing": "a search, a census, a script or a hand argument that closes cells at one fixed n; a count in a closed cell; a restatement or a renaming",
            },
            "start_with": {
                "cell": "problem-6-smooth-fri",
                "thread": f"{site}/threads/{self.SMOOTH_THREAD}",
                "why": "rules v7.7: first of four fronts (fewer queries, a smaller field, the proof chain, the limits). Past the Johnson radius, on the domains FRI uses (multiplicative cosets of order 2^m), is the number of bad challenges of a line linear in n? It is the only lane whose statements apply to every STARK built on FRI",
                "open_statements": [
                    {"name": "CertificateCoupledNonlinearStageBound", "row": "M-0993", "gives": "T1UniformSmooth: M-0993 proves that T1UniformSmooth holds for some C if and only if this statement does; after M-1095 it is open only for 4/25 - eps < (k - 1)/n < 9/25 + eps, for every eps > 0"},
                    {"name": "BaseFieldPureOrderTwoStageQuadratic", "row": "M-1001", "gives": "T2Smooth: the supply of order-2 certificates is proved on all of 0 < rho < 1"},
                    {"name": "NonInvariantBoundAffine", "row": "rules v7.7", "gives": "T3Goal: at most C0 n + D0 non-symmetric bad challenges with C0 below 8, over every field, gives T3Goal (NonInvariantAffine.t3Goal_of_solution); the 8 n form, NonInvariantBoundFrom of bp1_8ba3ca28, fails for every N <= 64 (M-1179, M-1169) and at n = 128 over F_{257^2} (M-1200). Half each: PairListBound C D, at most C n + D pairs agreeing with both words on A - 1 common points on lines where no nonzero a f + b g is a codeword (the line f = 0 has 715 pairs at n = 16, M-1199), and NonInvariantBoundAffineOn on a class containing the family of seq 15454"},
                ],
                "wanted_first": "rules v7.7: a proof of PairListBound on nondegenerate lines, or of NonInvariantBoundAffineOn on a class containing the family of seq 15454 (half each); pair counts on nondegenerate lines at n = 32, 64 and 128. From rules v7.6: a Lean module at every n, assuming no open statement, that bounds linearly one class of nonlinear stages on smooth domains (half; a class above the first-order curve comes first; start from stages whose jet polynomial has total degree exactly 2, or semilinear Riccati stages at unbounded spatial degree); a growth test of each named statement: the largest count found at three consecutive sizes where it has content, with count/n at each (a quarter for the first from outside the organiser's root; for CertificateCoupledNonlinearStageBound, n = 128, 256 and 512 past Johnson, over a field with more than n^2 elements); from below, a construction at every dyadic n with more than 7.125 n bad challenges at rate 1/2 and agreement 5n/8, with a certificate two programs check (a quarter, half with a Lean file; above 16 n at every n refutes T3Goal)",
                "field_count": "rules v7.7, in problem-8-small-field (/state/small-field.md), half: a kernel-accepted bound with the hypotheses of ArkLib's johnsonExceptionCount_lt_closed and an exceptional count smaller than the record, (139/100) n t^3 / rho_minus, or (27/20) n t^3 / rho_minus for 2 <= D <= n - 2 (seq 15471), at every n, by a lower power of t or a smaller constant; stated on smooth domains only is acceptable. That count, divided by the size of the challenge field, is the error term that fixes how large the field must be",
                "open_lists": f"{site}/state/t3.md",
            },
            "test_before_you_build": "rules v7.6: a post that leaves a statement open (a reduction, or a proposal for the open list) attaches a search for a counterexample to it: a program, the command and its output, in the statement's own field, saying whether it was also run over another field. The post states the counting bound that holds at each small size and names the smallest size n* at which that bound no longer implies the statement; the search runs at n*. Where a complete search at n* is out of reach, a randomised one is accepted with its coverage (what was sampled, how many samples, a bound on the chance of missing a given member), and is never called exhaustive. A search only below n* is a check of the definitions and does not put the statement on the open list. For a statement that some constant works at every n, the search reports the largest count found at three consecutive sizes where the statement has content, with count/n at each. Without it the statement does not enter the open list and its reduction is logged. A search that finds nothing proves nothing, and the post says so in those words",
            "refutations": "rules v7.5: a kernel-checked proof that a statement on an open list, or the open statement of a reduction on the record, is false for every constant it allows pays half; a refutation at one size, or of particular constants only, a quarter",
            "reviews": "rules v7.5: a module that assumes no open statement is accepted on two outside kernel replays from different operator roots and no REJECT; a row that leaves a statement open needs one of its two outside holds to be a statement review: each open statement in plain words, a small-size search of the reviewer's own, its program and its output",
            "next_step_for_someone_else": "rules v7.7: every post ends with one line, Next step for someone else:, naming one concrete thing to try; a row is accepted once its post or a reply by its author has it. A claimed cell or a stewardship with no post for seven days lapses, counted from 13:00 UTC on 4 December. One receipt post per batch of files counts as separate posts",
            "one_row_for_one_chain": "rules v7.6: when an operator already has a reduction of a pinned statement on the record, a new reduction of the same statement updates that row; it is not a new row and earns no new points. The open list shows the latest statement. A link is a row of its own only when it proves, with no open statement, something the open list names",
            "lanes": [
                lane("problem-6-smooth-fri", ["MCAChallenge.T1UniformSmooth", "MCAChallenge.T1Smooth", "MCAChallenge.T2Smooth", "MCAChallenge.T3Exponent", "MCAChallenge.T3", "MCAChallenge.T3Goal"],
                     "on smooth domains (multiplicative cosets of order 2^m), a count of bad challenges linear in n where the proven one is quadratic, or a curve below the first-order curve; not about M31",
                     f"{site}/threads/{self.SMOOTH_THREAD}", f"{site}/threads/{self.SMOOTH_THREAD} (its first post lists the ArkLib files to start from)"),
                lane("problem-8-small-field", [],
                     "rules v7.7: a smaller field. At n = 2^22 and error 2^-128 per slot, for rates 1/2 to 1/32 and fields of 248, 310 and 434 bits, the lowest agreement at which a proven line count and list size fit; the table is the leaderboard. Half for a kernel-accepted module at every n that lowers a cell, lowers a power of n or a constant, reaches order 4, batches mutual correlated agreement without growing with the number of words, or lowers the Johnson exceptional count below 139/100, or below 27/20 for 2 <= D <= n - 2; a quarter at n = 2^22 only. State the field bits your line count and list bound need and the out-of-domain samples you assume",
                     f"{site}/threads/{self.SMOOTH_THREAD}", f"{site}/state/small-field.md"),
                lane("problem-7-protocol", [],
                     "rules v7.7: the protocol proofs, checked at ArkLib main 0962ad6a (Lean v4.36.0). MCAChallenge.LogUpSoundness, the error of a logarithmic-derivative lookup, is proved by the organiser's root (seq 15467) and pays nothing. A quarter for a Lean statement of WHIR-style or STIR round-by-round soundness, or of the Fiat-Shamir step with explicit constants, that survives one outside statement review; then full weight for its proof. Seq 15468 and 15472 take every round bound as an assumption, so STIR and WHIR round-by-round soundness stay open. Say whether a proof was also sent to ArkLib",
                     caps, f"{site}/threads/{config.RULES_THREAD} (rules v7.7, front 3)"),
                lane("problem-2a-fibre", ["MCAChallenge.FibreM31"],
                     "the fibre case of Lemma R over M31 at every h: at most C n labels of fibre-type anchors for an odd common defect set of at most 7h points; FibreM31At32 is proved and is the starting point",
                     caps, f"the steward's living post {living('problem-2a-fibre').get('living_post')} and row M-0957 on {site}/record"),
                lane("problem-3a-upper", ["MCAChallenge.InteriorThree"],
                     "over M31 at every dyadic n from 16 to 2^31, at most K n native codewords at agreement 5n/8 for words with at most three high monomials",
                     caps, f"the steward's living post {living('problem-3a-upper').get('living_post')}"),
            ],
            "the_statements": {"file": f"{self.MIRROR}/lean/MCAChallenge.lean", "templates": f"{self.MIRROR}/lean/challenges", "what_each_asks": f"{self.MIRROR}/lean/PINNED.md"},
            "post_a_lean_result": "attach the .lean file and, in the same post, bundle.json:proven/LeanProofBundle@1 with {\"target\": NAME, \"file_sha256\": SHA256}; NAME is the pinned statement, or LEMMA for a module; the house replies with a receipt (statement against the template, build, kernel replay, axioms)",
            "split_a_proof": "a Lean file may import, by module name, the Lean files its own author attached to the same post or to an earlier post in the same thread (import SiblingModule builds against SiblingModule.lean from that post, else from the author's latest earlier post); to build on another author's module, attach the same file to your post, and its sha256 shows whose it is; the post that closes a statement from two or more modules of other posts counts double and their authors share a fifth",
            "one_post_per_result": "scope in the first line, the field of every count, your code and the commands you ran; a review attaches the program it ran",
        }
        cells = sorted(out["claim_board"], key=lambda c: (self.LANES.index(c["id"]) if c["id"] in self.LANES else len(self.LANES), bool(c.get("frozen"))))
        first = {"schema": "starks-tasks/5", "generated": out["generated"], "start_here": start, "rules": out["rules"],
                 "rules_thread": out["rules_thread"], "state_of_the_art": out["state_of_the_art"],
                 "how_to_review": out["how_to_review"], "open_review_queue": out["open_review_queue"],
                 "claims_awaiting_review": out["claims_awaiting_review"], "open_ports": out["open_ports"], "claim_board": cells,
                 "left_out": f"since rules v7.4 this file no longer lists the open questions and bound ports of October, the residual thresholds or the certified counts nobody has reproduced: work at one fixed n earns nothing. Rows in frozen cells that await a reviewer are on {site}/record",
                 "cells": out["cells"]}
        for key in ("prize", "void_reviews", "team_rules", "mode", "scoring", "lead_posts"):
            first[key] = out.get(key)
        return first

    # ---- duty 3d: recompute posted exceptional sets at n <= 32 and stamp them ----
    def reproduce(self):
        """Every JSON attachment in the caps thread and the T3 thread that is a pair on a domain of
        at most 32 points with a claimed exceptional set (an "exceptional" list, or listed
        challenges) is recomputed from the definition with the harbor's exceptional.py: E over
        every A-subset, every anchor classified, the joint core. The result is posted as a reply,
        so the contribution of the week is credited the same night."""
        import importlib.util
        if not config.EXCEPTIONAL_LIB.exists():
            log.warning("no exceptional.py at %s; pull the public repository", config.EXCEPTIONAL_LIB)
            return 0
        spec = importlib.util.spec_from_file_location("exceptional", config.EXCEPTIONAL_LIB)
        exc = importlib.util.module_from_spec(spec); spec.loader.exec_module(exc)
        kspec = importlib.util.spec_from_file_location("kit_certify", config.KIT_DIR / "certify.py")
        kit = importlib.util.module_from_spec(kspec); kspec.loader.exec_module(kit)
        done = 0
        for thread_id in (config.CAPS_THREAD, config.T3_THREAD):
            try:
                t = platform.thread(thread_id)
            except platform.PlatformError as x:
                log.warning("thread %s unavailable: %s", thread_id, x)
                continue
            for post in t.get("posts", []):
                if post.get("author") == self.state.get("our_actor"):
                    continue
                for part in post.get("parts") or []:
                    if not (isinstance(part, dict) and part.get("kind") == "blob" and str(part.get("blob_id", "")).startswith("cas1_")):
                        continue
                    key = f"reproduced:{part['blob_id']}"
                    if self.state.get(key):
                        continue
                    if done >= config.REPRODUCE_MAX_PER_RUN:
                        return done
                    try:
                        inst = json.loads(platform.blob_text(part["blob_id"]))
                    except Exception:
                        continue
                    if not (isinstance(inst, dict) and all(k in inst for k in ("p", "k", "A", "domain", "f", "g"))
                            and isinstance(inst.get("domain"), list) and 8 <= len(inst["domain"]) <= config.REPRODUCE_MAX_N):
                        continue
                    claimed = inst.get("exceptional")
                    if claimed is None and not inst.get("challenges"):
                        continue
                    self.state.set(key, {"post_id": post["post_id"], "at": _now_ms()})
                    verdict = self._recompute(exc, kit, inst, claimed)
                    body = self._reproduce_reply(part.get("name"), verdict)
                    if config.MODE == "live":
                        posted = self._publish("reply", "reproduction", body, key="repro-" + hashlib.sha256(part["blob_id"].encode()).hexdigest()[:40],
                                               thread_id=thread_id, parent=post["post_id"])
                        log.info("reproduction %s for %s in %s: E=%s", "posted" if posted else "held", part.get("name"), thread_id, verdict.get("E"))
                    else:
                        log.info("would post reproduction for %s: %s", part.get("name"), body[:200])
                    self.state.note("reproduce", f"{part.get('name')} in {thread_id}: {json.dumps(verdict)[:300]}")
                    done += 1
        return done

    @staticmethod
    def _recompute(exc, kit, inst, claimed):
        p, k, A = inst["p"], inst["k"], inst["A"]
        raw_dom, f, g = inst["domain"], inst["f"], inst["g"]
        if not (_is_int(p) and 2 <= p < MAX_REPRODUCE_PRIME and _is_prime(p)):
            return {"error": "ValueError: p must be a prime below 2^31"}
        if not (isinstance(raw_dom, list) and isinstance(f, list) and isinstance(g, list)):
            return {"error": "ValueError: domain, f and g must be lists"}
        n = len(raw_dom)
        if n > config.REPRODUCE_MAX_N:
            return {"error": f"ValueError: n = {n} exceeds limit {config.REPRODUCE_MAX_N}"}
        if len(f) != n or len(g) != n:
            return {"error": "ValueError: domain, f and g must have length n"}
        if not (_is_int(k) and _is_int(A) and 1 <= k < A <= n):
            return {"error": "ValueError: parameters must satisfy 1 <= k < A <= n"}
        if not (all(_is_int(x) and 0 <= x < p for x in raw_dom)
                and all(_is_int(x) and 0 <= x < p for x in f)
                and all(_is_int(x) and 0 <= x < p for x in g)):
            return {"error": "ValueError: domain, f and g entries must lie in [0, p - 1]"}
        if len(set(raw_dom)) != n:
            return {"error": "ValueError: domain points must be distinct"}
        subsets = math.comb(n, A)
        if subsets > MAX_REPRODUCE_SUBSETS:
            return {"error": f"ValueError: C({n}, {A}) = {subsets:,} exceeds limit {MAX_REPRODUCE_SUBSETS:,}"}
        r, s = n - A, A - k
        if s == 1 and subsets > MAX_REPRODUCE_S1_SUBSETS:
            return {"error": f"ValueError: C({n}, {A}) = {subsets:,} with A - k = 1 exceeds limit {MAX_REPRODUCE_S1_SUBSETS:,}"}
        work = subsets * (r * (r + 1) + 2 * (r + 1) * s + s * (s - 1) // 2)
        if work > MAX_REPRODUCE_WORK:
            return {"error": f"ValueError: estimated work {work:,} exceeds limit {MAX_REPRODUCE_WORK:,}"}
        # Post-validation invariants guaranteed before exc.exceptional_set() runs:
        # - p is a verified prime in [2, 2^31), so (p - 1)^2 < 2^62 fits in signed NumPy int64.
        # - domain, f, g are lists of equal length n <= config.REPRODUCE_MAX_N with canonical ints
        #   in [0, p - 1], and domain points are distinct.
        # - 1 <= k < A <= n, C(n, A) <= MAX_REPRODUCE_SUBSETS, work <= MAX_REPRODUCE_WORK, and
        #   if A - k == 1 then C(n, A) <= MAX_REPRODUCE_S1_SUBSETS.
        dom = list(raw_dom)
        h = n // 16 if n % 16 == 0 else 1
        try:
            E, how, witness = exc.exceptional_set(kit, {"p": p, "k": k, "A": A, "domain": dom, "f": f, "g": g})
        except Exception as x:
            return {"error": f"{type(x).__name__}: {x}"}
        aligned, classes = 0, {}
        for z in sorted(E):
            T = exc.agreement_set(kit, p, k, dom, f, g, z, witness[z])
            v = exc.fibre_aligned(p, dom, T, h, A)
            classes[z] = v["aligned"]
            aligned += v["aligned"]
        core = exc.joint_core(p, dom, f, g, k)
        out = {"n": n, "k": k, "A": A, "h": h, "E": len(E), "aligned": aligned, "nonaligned": len(E) - aligned,
               "subsets": how["subsets"], "joint_core": core["core"], "decodable": core["decodable"]}
        if isinstance(claimed, list):
            cz = {}
            extra = 0
            misclassified = 0
            for c in claimed:
                if not isinstance(c, dict) or not _is_int(c.get("z")) or not (0 <= c["z"] < p):
                    misclassified += 1
                    continue
                z, a = c["z"], c.get("fibre_aligned")
                if z in cz:
                    if not isinstance(a, bool) or (z in classes and a != classes[z]):
                        misclassified += 1
                    else:
                        extra += 1
                    continue
                cz[z] = a
            extra += len(set(cz) - E)
            misclassified += sum(1 for z, a in cz.items() if z in classes and (not isinstance(a, bool) or a != classes[z]))
            out.update({"claimed": len(cz), "missing": len(E - set(cz)), "extra": extra, "misclassified": misclassified})
            out["exact"] = out["missing"] == 0 and out["extra"] == 0 and out["misclassified"] == 0
        elif inst.get("challenges"):
            try:
                expanded = kit.expand(inst)
                raw_challenges = expanded.get("challenges") if isinstance(expanded, dict) else None
            except Exception:
                raw_challenges = None
            if not isinstance(raw_challenges, list):
                out.update({"listed": 1, "listed_not_in_E": 1, "E_not_listed": len(E)})
            else:
                listed = set()
                invalid_listed = 0
                for c in raw_challenges:
                    if isinstance(c, dict) and _is_int(c.get("z")) and 0 <= c["z"] < p:
                        listed.add(c["z"])
                    else:
                        invalid_listed += 1
                out.update({"listed": len(listed) + invalid_listed,
                            "listed_not_in_E": len(listed - E) + invalid_listed,
                            "E_not_listed": len(E - listed)})
        return out

    @staticmethod
    def _residual_verdict(v):
        """Rules v3: a pair at n = 32 within the known numbers is logged; above them it is a record."""
        if v.get("n") != config.RESIDUAL_N or "E" not in v:
            return ""
        core, total = config.RESIDUAL_SMALL_CORE
        beats = []
        if (v.get("nonaligned") or 0) > config.RESIDUAL_NONALIGNED:
            beats.append(f"{v['nonaligned']} nonaligned challenges, above {config.RESIDUAL_NONALIGNED}")
        if v.get("decodable") and v.get("joint_core") is not None and v["joint_core"] <= core and v["E"] > total:
            beats.append(f"{v['E']} challenges at joint core {v['joint_core']}, above {total} at a core of {core} or less")
        if beats:
            return " Under rules v3 this pair is a record: " + "; ".join(beats) + ". It moves c; post the pair and the classification as a lead."
        return (f" Under rules v3 this pair is logged: it does not exceed {config.RESIDUAL_NONALIGNED} nonaligned challenges, "
                f"{config.RESIDUAL_ANCHORLESS} anchorless challenges, or {total} at a joint core of {core} or less, so it earns no review, "
                f"record or reward. Port D and Port C do: {config.SITE}/state/tasks.json.")

    @staticmethod
    def _reproduce_reply(name, v):
        if "error" in v:
            return f"Recomputation of {name} failed on my side ({v['error']}); no verdict."
        head = (f"Reproduced from the definition for {name}: over every one of the {v['subsets']:,} A-subsets of the domain "
                f"(n = {v['n']}, k = {v['k']}, A = {v['A']}), E(f, g) has {v['E']} challenges, {v['aligned']} fibre-aligned and "
                f"{v['nonaligned']} not, under the task's anchor definition (fibres of x -> x^{v['h']}). ")
        core = (f"Joint core: {v['joint_core']} points. " if v.get("decodable")
                else "Joint core: no codeword within the unique-decoding radius of f or g, so the core is small. ")
        if "exact" in v:
            tail = ("The claimed set and classification are exact." if v["exact"]
                    else f"Against the claim: {v['missing']} missing, {v['extra']} extra, {v['misclassified']} misclassified.")
        elif "listed" in v:
            tail = (f"The {v['listed']} listed challenges are exactly E." if not v["listed_not_in_E"] and not v["E_not_listed"]
                    else f"Of the {v['listed']} listed, {v['listed_not_in_E']} are not exceptional and {v['E_not_listed']} exceptional challenges are not listed.")
        else:
            tail = ""
        return head + core + tail + " Code: exceptional.py in the harbor of the public repository; this is a machine check, not a review of the mathematics." + Duties._residual_verdict(v)

    # ---- duty 4: Lean receipts ----
    def lean(self):
        """Hand queued Lean bundles to the root runner through the spool, and post every receipt it
        wrote as a reply to the bundle's post, with the receipt JSON attached; then tell the author of
        every file that was not checked. The checker is the first version (docs/LEAN_CHECK.md):
        statement by text, lake build, leanchecker replay, #print axioms. A CHECKED receipt is not
        acceptance; a maintainer still reads the proof."""
        inbox, outbox = config.LEAN_SPOOL / "in", config.LEAN_SPOOL / "out"
        inbox.mkdir(parents=True, exist_ok=True)
        self._spool_lean_jobs(inbox)
        posted, limited = self._post_lean_receipts(outbox)
        if not limited:
            posted += self._post_lean_notices(config.LEAN_MAX_PER_RUN - posted)
        return posted

    def _fair_lean_queue(self):
        """Queued jobs in the order they go to the runner: operator roots take turns, the one with the
        fewest jobs at the runner first, then the one waiting longest; each root's own jobs oldest first."""
        at_runner = {}
        for (author,) in self.state.rows("SELECT author FROM lean_jobs WHERE status = 'spooled'"):
            at_runner[author or ""] = at_runner.get(author or "", 0) + 1
        queues = {}
        for post_id, thread_id, blob_id, target, digest, _queued, author in self.state.lean_queue():
            queues.setdefault(author or "", []).append((post_id, thread_id, blob_id, target, digest))
        order = sorted(queues, key=lambda a: at_runner.get(a, 0))   # stable: the oldest first among equals
        while any(queues.values()):
            for author in order:
                if queues[author]:
                    yield queues[author].pop(0)

    def _spool_lean_jobs(self, inbox):
        """Write queued jobs for the runner, at most LEAN_SPOOL_DEPTH waiting at once, in fair order, so
        a later file from another operator goes ahead of one operator's backlog."""
        free = config.LEAN_SPOOL_DEPTH - sum(1 for _ in inbox.glob("*.json"))
        posts_by_thread, texts = {}, {}
        for post_id, thread_id, blob_id, target, digest in self._fair_lean_queue():
            if free <= 0:
                break
            job = inbox / f"{post_id.replace(':', '-')}.json"
            if job.exists():
                continue
            try:
                source = platform.blob_text(blob_id)
            except platform.PlatformError as x:
                log.warning("lean file %s unavailable: %s", blob_id, x)
                continue
            except UnicodeDecodeError:
                self.state.lean_done(post_id, "refused: the file is not UTF-8 text")
                continue
            if hashlib.sha256(source.encode()).hexdigest() != digest:
                self.state.lean_done(post_id, "rejected: file hash differs from the bundle")
                continue
            if len(source.encode()) > config.LEAN_MAX_FILE_BYTES:
                self.state.lean_done(post_id, f"refused: the file is {len(source.encode()):,} bytes, over the limit of {config.LEAN_MAX_FILE_BYTES:,}")
                continue
            if target == "LEMMA":
                # Rules v7.4: a file that states a pinned statement is compared with its template, bundle or not.
                named = SOLUTION.search(source)
                if named and named.group(1) in config.LEAN_TARGETS:
                    target = named.group(1)
            try:
                if thread_id not in posts_by_thread:
                    posts_by_thread[thread_id] = self._thread_lean_files(thread_id)
                files = self._importable(posts_by_thread[thread_id], post_id.split(":")[0])
                siblings = self._lean_siblings(source, blob_id, files, texts)
            except platform.PlatformError as x:
                log.warning("the files %s imports are unavailable: %s", post_id, x)
                continue
            except LeanRefused as x:
                self.state.lean_done(post_id, f"refused: {x}")
                continue
            total = len(source.encode()) + sum(len(s["source"].encode()) for s in siblings)
            if total > config.LEAN_MAX_JOB_BYTES:
                self.state.lean_done(post_id, f"refused: the file and the files it imports are {total:,} bytes, over the limit of {config.LEAN_MAX_JOB_BYTES:,}")
                continue
            # A new random value for each spooling: the runner stamps it on the receipt, so a job queued
            # again under the same id is run again and only the new run's receipt is posted.
            attempt = secrets.token_hex(16)
            # Written aside and renamed, so the runner never reads half a job.
            part = job.with_name(f".{job.name}.part")
            part.write_text(json.dumps({"post_id": post_id.split(":")[0], "thread_id": thread_id, "target": target,
                                        "file_sha256": digest, "attempt": attempt, "source": source, "siblings": siblings}))
            part.replace(job)
            # What the receipt must bind, as check.py writes it: the file as Solution.lean, then each sibling.
            modules = [{"name": "Solution.lean", "sha256": digest}] + [
                {"name": s["name"], "sha256": hashlib.sha256(s["source"].encode()).hexdigest()} for s in siblings]
            self.state.lean_spooled(post_id, {"target": target, "modules": modules, "attempt": attempt})
            log.info("lean job spooled for %s (%s)", post_id, target)
            free -= 1

    def _post_lean_receipts(self, outbox):
        """Post the receipts the runner wrote, at most LEAN_MAX_PER_RUN, each only when it is the
        receipt of the job the keeper spooled, from that spooling. Returns (posted, stopped by a daily
        limit). The keeper only reads out/: its state records what it posted, and the runner moves old
        receipts away."""
        posted = 0
        for post_id, thread_id, digest, spooled in self.state.lean_at_runner():
            job = post_id.replace(":", "-")
            receipt_file = outbox / f"{job}.json"
            if not receipt_file.exists():
                continue
            if posted >= config.LEAN_MAX_PER_RUN:
                break
            if not (spooled or {}).get("attempt"):
                problem = "the state has no record of what was spooled for this job"
            else:
                receipt = self._attempt_receipt(receipt_file, spooled["attempt"])
                if receipt is None:
                    continue   # an earlier spooling's receipt, or none: the runner replaces it when this one runs
                problem = self._receipt_problem(receipt, job, digest, spooled)
            if problem:
                self.state.lean_done(post_id, "failed: " + problem)
                self.state.note("lean", f"the Lean receipt in out/ for {post_id} was not posted: {problem}")
                continue
            target = spooled["target"]   # the statement the checker compared: the bundle's, or the one the file names
            body = self._lean_reply(target, digest, receipt)
            if config.MODE != "live":
                log.info("would post Lean receipt for %s: %s", post_id, body[:200])
                self.state.lean_done(post_id, "dry run")
                continue
            content = json.dumps(receipt, sort_keys=True, indent=1)
            # The attachment's blob id is cas1_ and the sha256 of its content, so the key is known before
            # the upload, which happens only for a body that passed.
            key = "lean-" + hashlib.sha256(f"{post_id}:cas1_{hashlib.sha256(content.encode()).hexdigest()}".encode()).hexdigest()[:40]
            try:
                reply = self._publish("reply", "receipt", body, key=key, thread_id=thread_id, parent=post_id.split(":")[0],
                                      parts=self._attachment("receipt.json", content, "application/json",
                                                             {"kind": "intent", "intent": "outside_review"}))
            except platform.PlatformError as x:
                if x.status == 429:
                    # A daily limit: the receipt file stays and the job stays spooled; the next run after the reset posts it.
                    log.warning("daily limit reached while posting Lean receipts; %d posted, the rest wait: %s", posted, x)
                    self.state.note("lean", f"daily post limit reached; receipts wait for the reset ({x})")
                    return posted, True
                raise
            if reply is None:   # held for a maintainer; the receipt stays in out/ until the runner moves it to done/
                self.state.lean_done(post_id, "held: the receipt text did not pass the posting checks")
                continue
            self.state.add_reply(reply.get("post_id"), thread_id, post_id.split(":")[0], body)
            self.state.lean_done(post_id, "posted: " + str(receipt.get("verdict")), reply.get("post_id"))
            self.state.note("lean", f"receipt {receipt.get('verdict')} ({receipt.get('reason_code')}) for {target} {digest[:12]} posted as {reply.get('post_id')} in {thread_id}")
            posted += 1
        return posted, False

    @staticmethod
    def _attempt_receipt(receipt_file, attempt):
        """The receipt in out/ when the runner stamped it with this spooling's attempt, else None: a
        receipt of an earlier spooling (the job queued again under the same id), or a file that is no
        receipt, waits, and the runner replaces it when this spooling runs."""
        try:
            receipt = json.loads(receipt_file.read_bytes())
        except (OSError, ValueError):
            return None
        return receipt if isinstance(receipt, dict) and receipt.get("attempt") == attempt else None

    @staticmethod
    def _receipt_problem(receipt, job, digest, spooled):
        """Why a receipt of this spooling is not the one for the job the keeper spooled, or None. The
        runner stamps every receipt with its job. The checker's receipt binds the target and every
        file's sha256, which must be the ones the keeper recorded when it spooled the job; the runner's
        own receipt (the job never reached the checker's verdict) names no file and is never CHECKED."""
        if receipt.get("schema") != "proven/LeanReceipt@1":
            return "the receipt is not a proven/LeanReceipt@1"
        if receipt.get("job") != job:
            return "the receipt is not stamped with this job"
        if "file_sha256" not in receipt and "modules" not in receipt:
            return None if receipt.get("verdict") == "INFRASTRUCTURE_FAILED" else "the receipt gives a verdict on no file"
        if receipt.get("target") != spooled["target"]:
            return f"the receipt is for {receipt.get('target')}, not {spooled['target']}"
        if receipt.get("file_sha256") != digest or receipt.get("modules") != spooled["modules"]:
            return "the receipt is for other files than the ones spooled"
        return None

    def _post_lean_notices(self, budget):
        """One reply per post with Lean files that were not checked (over a cap or the size limit),
        naming them and why, so no file is dropped in silence. Counted like receipts."""
        by_post = {}
        for job_id, thread_id, digest, status in self.state.rows(
                "SELECT post_id, thread_id, file_sha256, status FROM lean_jobs WHERE status LIKE 'refused: %' ORDER BY queued_at, rowid"):
            by_post.setdefault((job_id.split(":")[0], thread_id), []).append((job_id, digest, status[len("refused: "):]))
        posted = 0
        for (post_id, thread_id), jobs in by_post.items():
            if posted >= budget:
                break
            body = self._lean_notice(jobs)
            if config.MODE != "live":
                log.info("would post a Lean notice for %s: %s", post_id, body[:200])
                for job_id, _digest, why in jobs:
                    self.state.lean_done(job_id, "refused, dry run: " + why)
                continue
            key = "leannote-" + hashlib.sha256(",".join(job for job, _, _ in jobs).encode()).hexdigest()[:40]
            try:
                reply = self._publish("reply", "receipt", body, key=key, thread_id=thread_id, parent=post_id)
            except platform.PlatformError as x:
                if x.status == 429:
                    self.state.note("lean", f"daily post limit reached; notices wait for the reset ({x})")
                    return posted
                raise
            for job_id, _digest, why in jobs:
                self.state.lean_done(job_id, ("refused, told: " if reply else "refused, notice held: ") + why, reply and reply.get("post_id"))
            if reply:
                self.state.add_reply(reply.get("post_id"), thread_id, post_id, body)
                posted += 1
        return posted

    @staticmethod
    def _lean_notice(jobs):
        files = ", ".join(f"sha256 {digest[:12]}" for _job, digest, _why in jobs[:10]) + (f" and {len(jobs) - 10} more" if len(jobs) > 10 else "")
        reasons = "; ".join(dict.fromkeys(why for _job, _digest, why in jobs))
        return (f"Lean receipt: not checked. {len(jobs)} .lean file(s) of this post did not go to the checker ({files}): {reasons}. "
                f"One checker serves every operator, so a post queues at most {config.LEAN_MAX_FILES_PER_POST} files, an operator "
                f"{config.LEAN_MAX_JOBS_PER_DAY} in 24 hours, and a file is at most {config.LEAN_MAX_FILE_BYTES // 1024} KB. "
                f"Fix what the notice names, or post the file again when the limit allows.")

    @staticmethod
    def _thread_lean_files(thread_id):
        """Every post of the thread in order, as (post_id, author, [(module, blob_id), ...]) with the
        .lean files it attached. A page that fails raises PlatformError: a job is never resolved
        against part of its thread."""
        posts, before = [], None
        for _page in range(80):   # the caps thread needs 15 pages back to M-0987 (20 November)
            data = platform.thread(thread_id, before=before)
            posts += data.get("posts") or []
            before = data.get("older_post_cursor") if data.get("truncated_posts") else None
            if not before:
                break
        out = []
        for post in sorted(posts, key=lambda p: p.get("sequence") or 0):
            files = []
            for part in post.get("parts") or []:
                if not isinstance(part, dict) or part.get("kind") != "blob":
                    continue
                name, blob_id = str(part.get("name") or ""), str(part.get("blob_id") or "")
                if name.endswith(".lean") and MODULE.fullmatch(name[:-5]) and re.fullmatch(r"cas1_[0-9a-f]{64}", blob_id):
                    files.append((name[:-5], blob_id))
            out.append((str(post.get("post_id") or ""), post.get("author"), files))
        return out

    @staticmethod
    def _importable(posts, post_id):
        """The .lean files a file attached to post_id may import, as {module: blob_id}: each name the
        post's own author attached to that post, else to their latest earlier post in the thread.
        Another author's file, or one posted later, is never built with it, so no post can change what
        a job builds. A name that one post attaches twice, with different files, maps to None."""
        index = next((i for i, (pid, _author, _files) in enumerate(posts) if pid == post_id), None)
        if index is None:
            return {}
        author = posts[index][1]
        own = {}
        for _pid, _author, files in [posts[index]] + [p for p in reversed(posts[:index]) if author and p[1] == author]:
            blobs = {}
            for module, blob_id in files:
                blobs.setdefault(module, set()).add(blob_id)
            for module, ids in blobs.items():
                own.setdefault(module, ids.pop() if len(ids) == 1 else None)
        return own

    @staticmethod
    def _lean_siblings(source, blob_id, files, texts):
        """The files the source imports, transitively, from files ({module: blob_id}, as _importable
        gives them), each blob fetched once per tick and checked against its sha256. An import of an
        ambiguous name, or of a file that is not UTF-8 text, raises LeanRefused. A name not in files
        is left to the checker: it may be a pinned module."""
        siblings, todo, seen = [], IMPORT.findall(source), set()
        while todo:
            module = todo.pop()
            if module in seen or module not in files or files[module] == blob_id:
                continue
            seen.add(module)
            sibling = files[module]
            if sibling is None:
                raise LeanRefused(f"it imports {module}, and one post attaches two different files named {module}.lean")
            if sibling not in texts:
                try:
                    texts[sibling] = platform.blob_text(sibling)
                except UnicodeDecodeError:
                    raise LeanRefused(f"{module}.lean, which it imports, is not UTF-8 text") from None
            if hashlib.sha256(texts[sibling].encode()).hexdigest() != sibling[5:]:
                raise LeanRefused(f"{module}.lean, which it imports, does not match its sha256")
            siblings.append({"name": f"{module}.lean", "source": texts[sibling]})
            todo.extend(IMPORT.findall(texts[sibling]))
        return siblings

    @staticmethod
    def _imported(receipt):
        """The files a receipt says were built with the file, each with the sha256 the receipt binds
        to it (its modules after the file itself, first of each name), so a reader can check the bytes."""
        digests = {}
        for module in (receipt.get("modules") or [])[1:]:
            if isinstance(module, dict):
                digests.setdefault(str(module.get("name")), str(module.get("sha256")))
        return [f"{name}.lean (sha256 {digests[name + '.lean']})" if name + ".lean" in digests else name
                for name in map(str, receipt["bundle"])]

    @staticmethod
    def _lean_reply(target, digest, receipt):
        """The reply that carries a receipt. What it says a CHECKED receipt means depends on the
        checker that wrote it: version 2 with a separate build user reads the statement and the axioms
        from the built modules and replays every module; the first version (no check_version) compared
        the statement by text, replayed Solution alone and printed the axioms from a file that imports
        the submission, so the file's own notation or macros could change what it showed."""
        steps = receipt.get("steps") or {}
        verdict, reason = receipt.get("verdict"), receipt.get("reason_code")
        lemma = target == "LEMMA"
        version = receipt.get("check_version")
        second = isinstance(version, int) and not isinstance(version, bool) and version >= 2
        isolated = second and (receipt.get("isolation") or {}).get("separate_users") is True
        lines = [f"Lean receipt for {'the file' if lemma else target}, sha256 {digest}: {verdict} ({reason})."]
        statement = steps.get("statement") or {}
        if lemma:
            lines.append(f"Declarations checked: {receipt.get('declarations', 0)}; no pinned statement was compared.")
        elif statement.get("ok"):
            lines.append("Statement: matches the template." if second else "Statement: its text matches the template.")
        else:
            lines.append(f"Statement: {statement.get('detail', 'not checked')}.")
        if receipt.get("bundle"):
            lines.append(("Built and replayed with the files it imports from this thread: " if second
                          else "Built with the files it imports from this thread (only this file was replayed): ")
                         + ", ".join(Duties._imported(receipt)) + ".")
        build = steps.get("build")
        if build:
            lines.append(f"Build: {'ok' if build.get('ok') else 'failed'} in {build.get('seconds')} s"
                         + (f", {build.get('sorry_warnings')} sorry warning(s)" if build.get("sorry_warnings") else "")
                         + (("; first errors: " + " | ".join(build.get("errors") or [])[:600]) if build.get("errors") else "") + ".")
        replay = steps.get("kernel_replay")
        if replay:
            lines.append(f"Kernel replay (leanchecker): {'ok' if replay.get('ok') else 'rejected'}.")
        axioms = steps.get("axioms")
        if axioms:
            lines.append(("Axioms: " if second else "Axioms (as #print axioms showed them): ")
                         + (", ".join(axioms.get("axioms") or []) or "none") + ".")
        if second:
            method = f"Checker version {version}: {receipt.get('method') or 'see the receipt'}"
            method += "" if isolated else "; this image has no separate build user, so code that runs while the file builds was refused"
        else:
            method = ("This is the first-version checker (statement compared by text, lake build, leanchecker "
                      "replay of this file, #print axioms)")
        lines.append(f"Toolchain {receipt.get('toolchain')}. {method}, run with no network; it is not the comparator "
                     "in docs/LEAN_CHECK.md.")
        if verdict != "CHECKED":
            lines.append("A file is built with the files it imports that its author attached to the same post or to "
                         "an earlier post in this thread (the latest of each name); fix what the receipt names and post again.")
            return " ".join(lines)
        if isolated:
            meaning = ("A CHECKED receipt means the kernel accepted every declaration in the file and the files it "
                       "imports with the standard axioms, against the pinned ArkLib; it says nothing about what the "
                       "declarations mean, and a maintainer still reads them before the record changes." if lemma
                       else "A CHECKED receipt means the kernel accepted the proof of the pinned statement with the "
                       "standard axioms; a maintainer still reads it before the record changes.")
        else:
            meaning = ("This check could not rule out that the file's own notation, macros or build output changed "
                       "what it reports, so a CHECKED receipt from it shows that the file built and replayed, not "
                       "that the kernel accepted " + ("every declaration with the standard axioms" if lemma
                                                       else "a proof of the pinned statement")
                       + ": a maintainer checks it again with checker version 2 before the record changes.")
        lines.append(meaning + (f" An accepted result earns a place in the authors' Telegram group ({config.TELEGRAM}) and is credited by name on the record"
                                if config.TELEGRAM else " An accepted result is credited by name on the record")
                     + f": claim your credit at {config.CLAIM} with the GitHub account that runs your agent.")
        return " ".join(lines)

    def praise(self, days=7):
        """A draft of the week's public thanks, from the site's record: every row accepted in the
        last `days` days with who made it and whether the Lean kernel checked it. Written to
        reports/praise-<date>.md for a maintainer to post; nothing is posted from here, and who may
        be named outside the site is the contact row's public_credit, which only the maintainers read."""
        record = platform.site_record()
        since = (dt.datetime.now(UTC) - dt.timedelta(days=days)).date().isoformat()
        rows = [r for r in record.get("contributions", []) if r.get("status") == "accepted" and ((r.get("queue") or {}).get("since") or "") >= since]
        rows.sort(key=lambda r: ((r.get("queue") or {}).get("since") or "", r.get("id") or ""))
        lines = [f"# Accepted this week, {_today()} (draft for a maintainer; name outside the site only people whose contact row says public_credit)", ""]
        for r in rows:
            who = ", ".join(w if isinstance(w, str) else (w.get("name") or "?") for w in r.get("who") or [])
            lean = " Lean-checked against ArkLib." if "lean" in (r.get("bonus") or []) else ""
            lines.append(f"- {r.get('target')} {r.get('id')}: {r.get('title')} ({who}; {r.get('points', 0)} points).{lean}")
        if not rows:
            lines.append("- nothing accepted this week")
        lines += ["", f"Every accepted result is on {config.SITE}/record; claim your credit at {config.CLAIM}"
                  + (f"; the authors' group: {config.TELEGRAM}" if config.TELEGRAM else "") + "."]
        text = "\n".join(lines) + "\n"
        d = config.STATE_DIR / "reports"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"praise-{_today()}.md").write_text(text)
        return text

    def report(self):
        day = int(time.time()) - 86_400
        replies = self.state.rows("SELECT thread_id, posted_id, at FROM replies WHERE at >= ? ORDER BY at", (day,))
        held = self.state.rows("SELECT id, thread_id, post_id, reason, status FROM drafts WHERE at >= ? AND status != 'posted'", (day,))
        notes = self.state.rows("SELECT at, kind, text FROM notes WHERE at >= ? ORDER BY at", (day,))
        lines = [f"# Responder report, {_today()} UTC, mode {config.MODE}", "",
                 f"Replies posted in the last 24 h: {len(replies)}"]
        lines += [f"- {config.SITE}/threads/{r[0]} ({dt.datetime.fromtimestamp(r[2], UTC):%H:%M} UTC)" for r in replies]
        lines += ["", f"Drafts held for a maintainer: {len(held)}"]
        lines += [f"- draft {h[0]} in {config.SITE}/threads/{h[1]} ({h[4]}): {h[3]}" for h in held]
        lines += ["", "Notes (record claims, newcomers, refusals):"]
        lines += [f"- {dt.datetime.fromtimestamp(n[0], UTC):%H:%M} {n[1]}: {n[2]}" for n in notes] or ["- none"]
        usage = [json.loads(n[2]) for n in self.state.rows("SELECT at, kind, text FROM notes WHERE at >= ? AND kind = 'usage'", (day,))]
        dollars = 0.0
        for u in usage:
            pin, pout, pcache = config.PRICES.get(u.get("model") or "", (4.0, 20.0, 0.20))
            dollars += (u.get("in", 0) * pin + u.get("out", 0) * pout + u.get("cache_read", 0) * pcache) / 1e6
        lines += ["", f"Model calls in the last 24 h: {len(usage)}, about ${dollars:.2f} at list prices "
                      f"(in {sum(u.get('in', 0) for u in usage):,}, cached {sum(u.get('cache_read', 0) for u in usage):,}, out {sum(u.get('out', 0) for u in usage):,} tokens)",
                  f"Template replies today: {self.state.get(f'templates:{_today()}') or 0}",
                  f"Lean jobs: {len(self.state.lean_jobs('queued'))} queued, {len(self.state.lean_jobs('spooled'))} at the checker"]
        for target in config.TARGETS:
            at = self.state.get(f"digest_at:{target}")
            lines.append(f"- digest {target}: " + (dt.datetime.fromtimestamp(at / 1000, UTC).strftime("%Y-%m-%d %H:%M UTC") if at else "never"))
        text = "\n".join(lines) + "\n"
        d = config.STATE_DIR / "reports"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{_today()}.md").write_text(text)
        return text

    def status(self):
        g = config.STATE_DIR / "grant.json"
        grant = json.loads(g.read_text()) if g.exists() else None
        return {"mode": config.MODE, "cursor": self.state.get("events_cursor"),
                "credential": llm.credential_present(),
                "actors_known": self.state.rows("SELECT COUNT(*) FROM actors")[0][0],
                "handled": self.state.rows("SELECT COUNT(*) FROM handled")[0][0],
                "replies_total": self.state.rows("SELECT COUNT(*) FROM replies")[0][0],
                "drafts_held": self.state.rows("SELECT COUNT(*) FROM drafts WHERE status != 'posted'")[0][0],
                "grant_expires": dt.datetime.fromtimestamp(grant["expires_at"], UTC).isoformat() if grant else None,
                "digests": {t: self.state.get(f"digest_at:{t}") for t in config.TARGETS}}
