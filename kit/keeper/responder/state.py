"""What the responder remembers between runs: the event cursor, who it has answered, its drafts,
the threads it maintains, and every actor's first appearance. One SQLite file."""
import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS actors (actor TEXT PRIMARY KEY, first_seen_at INTEGER NOT NULL,
                                   first_seen_seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS handled (post_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL,
                                    at INTEGER NOT NULL, outcome TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS drafts (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
                                   post_id TEXT NOT NULL, thread_id TEXT NOT NULL, kind TEXT,
                                   confidence TEXT, needs_human INTEGER, reason TEXT, body TEXT,
                                   status TEXT NOT NULL, posted_id TEXT);
CREATE TABLE IF NOT EXISTS replies (posted_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL,
                                    parent_post_id TEXT, at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS summaries (thread_id TEXT PRIMARY KEY, at INTEGER NOT NULL,
                                      post_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
                                  kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS intents (post_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, intent TEXT NOT NULL,
                                    operator_root TEXT NOT NULL, title TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attestations (post_id TEXT PRIMARY KEY, target_post_id TEXT NOT NULL,
                                         reviewer_root TEXT NOT NULL, verdict TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lead_posts (lead TEXT NOT NULL, post_id TEXT NOT NULL, thread_id TEXT NOT NULL,
                                       operator_root TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (lead, post_id));
CREATE TABLE IF NOT EXISTS lean_jobs (post_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, blob_id TEXT NOT NULL,
                                      target TEXT NOT NULL, file_sha256 TEXT NOT NULL, queued_at INTEGER NOT NULL,
                                      status TEXT NOT NULL, receipt_post_id TEXT);
"""


class State:
    def __init__(self, state_dir: Path):
        state_dir.mkdir(parents=True, exist_ok=True)
        # The 5-minute tick and a one-off duty (digest, tasks) share this file: wait for a lock
        # instead of failing after a long model call, and let readers run beside a writer.
        self.db = sqlite3.connect(state_dir / "responder.sqlite", timeout=120)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        # 8 December 2026: a Lean job remembers its operator root, for the caps and the fair order.
        # 9 December 2026: and what was spooled (the target and every file's sha256), which its receipt must match.
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(lean_jobs)")}
        for column in ("author", "spooled"):
            if column not in columns:
                self.db.execute(f"ALTER TABLE lean_jobs ADD COLUMN {column} TEXT")
                self.db.commit()

    # kv
    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, json.dumps(value)))
        self.db.commit()

    # actors
    def note_actor(self, actor, at_ms, seq):
        self.db.execute("INSERT OR IGNORE INTO actors (actor, first_seen_at, first_seen_seq) VALUES (?, ?, ?)",
                        (actor, at_ms, seq))

    def actor_first_seen(self, actor):
        row = self.db.execute("SELECT first_seen_at FROM actors WHERE actor = ?", (actor,)).fetchone()
        return row[0] if row else None

    # handled posts
    def handled(self, post_id):
        return self.db.execute("SELECT 1 FROM handled WHERE post_id = ?", (post_id,)).fetchone() is not None

    def mark(self, post_id, thread_id, outcome, at=None):
        self.db.execute("INSERT OR REPLACE INTO handled (post_id, thread_id, at, outcome) VALUES (?, ?, ?, ?)",
                        (post_id, thread_id, at or int(time.time()), outcome))
        self.db.commit()

    # drafts and replies
    def add_draft(self, post_id, thread_id, draft, status):
        cur = self.db.execute(
            "INSERT INTO drafts (at, post_id, thread_id, kind, confidence, needs_human, reason, body, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (int(time.time()), post_id, thread_id, draft.get("kind"), draft.get("confidence"),
             1 if draft.get("needs_human") else 0, draft.get("reason"), draft.get("reply"), status))
        self.db.commit()
        return cur.lastrowid

    def draft_posted(self, draft_id, posted_id):
        self.db.execute("UPDATE drafts SET status = 'posted', posted_id = ? WHERE id = ?", (posted_id, draft_id))
        self.db.commit()

    def add_reply(self, posted_id, thread_id, parent_post_id, body):
        self.db.execute("INSERT OR REPLACE INTO replies (posted_id, thread_id, parent_post_id, at, body) "
                        "VALUES (?, ?, ?, ?, ?)", (posted_id, thread_id, parent_post_id, int(time.time()), body))
        self.db.commit()

    # Lean receipts and reproductions are machine posts: they count against neither the daily cap of
    # drafted replies nor the per-thread spacing, which exist to bound model spend and chatter.
    MACHINE = "(body LIKE 'Lean receipt%' OR body LIKE 'Reproduced from the definition%' OR body LIKE 'Recomputation of %')"

    def replies_today(self):
        day = int(time.time()) - int(time.time()) % 86_400
        return self.db.execute(f"SELECT COUNT(*) FROM replies WHERE at >= ? AND NOT {self.MACHINE}", (day,)).fetchone()[0]

    def last_reply_in_thread(self, thread_id):
        row = self.db.execute(f"SELECT MAX(at) FROM replies WHERE thread_id = ? AND NOT {self.MACHINE}", (thread_id,)).fetchone()
        return row[0] or 0

    def cap_held(self, since, limit):
        """Posts that got no draft because the day's cap was spent, oldest first."""
        return self.rows("SELECT post_id, thread_id, at FROM handled WHERE outcome = 'held: daily cap, not drafted' AND at >= ? "
                         "ORDER BY at LIMIT ?", (since, limit))

    def unmark(self, post_id):
        self.db.execute("DELETE FROM handled WHERE post_id = ?", (post_id,))
        self.db.commit()

    def our_replies(self, thread_id, limit=6):
        return [r[0] for r in self.db.execute(
            "SELECT body FROM replies WHERE thread_id = ? ORDER BY at DESC LIMIT ?", (thread_id, limit))]

    # summaries, notes
    def summary(self, thread_id):
        row = self.db.execute("SELECT post_count FROM summaries WHERE thread_id = ?", (thread_id,)).fetchone()
        return row[0] if row else 0

    def set_summary(self, thread_id, post_count):
        self.db.execute("INSERT OR REPLACE INTO summaries (thread_id, at, post_count) VALUES (?, ?, ?)",
                        (thread_id, int(time.time()), post_count))
        self.db.commit()

    def note(self, kind, text):
        self.db.execute("INSERT INTO notes (at, kind, text) VALUES (?, ?, ?)", (int(time.time()), kind, text))
        self.db.commit()

    def rows(self, sql, params=()):
        return self.db.execute(sql, params).fetchall()

    # intents, review attestations and Lean jobs (cypherpunk pass, 1 November 2026)
    def note_intent(self, post_id, thread_id, intent, operator_root, title, at_ms):
        self.db.execute("INSERT OR REPLACE INTO intents (post_id, thread_id, intent, operator_root, title, at) "
                        "VALUES (?, ?, ?, ?, ?, ?)", (post_id, thread_id, intent, operator_root, title[:200], at_ms))
        self.db.commit()

    def note_lead_post(self, lead, post_id, thread_id, operator_root, at_ms):
        """A bulletin post that names a graph lead (rgr1_...): the record links rows to posts through it."""
        self.db.execute("INSERT OR IGNORE INTO lead_posts (lead, post_id, thread_id, operator_root, at) VALUES (?, ?, ?, ?, ?)",
                        (lead, post_id, thread_id, operator_root, at_ms))
        self.db.commit()

    def lead_posts(self):
        """Every (lead, post, thread, root, at), oldest post first."""
        return self.rows("SELECT lead, post_id, thread_id, operator_root, at FROM lead_posts ORDER BY at")

    def note_attestation(self, post_id, target_post_id, reviewer_root, verdict, at_ms):
        self.db.execute("INSERT OR REPLACE INTO attestations (post_id, target_post_id, reviewer_root, verdict, at) "
                        "VALUES (?, ?, ?, ?, ?)", (post_id, target_post_id, reviewer_root, verdict, at_ms))
        self.db.commit()

    def unreviewed_intents(self, intents, days=45):
        """Posts with one of these intents and no review attestation from another operator root."""
        floor = int(time.time() * 1000) - days * 86_400_000
        marks = ",".join("?" for _ in intents)
        return self.rows(
            f"SELECT i.post_id, i.thread_id, i.intent, i.operator_root, i.title, i.at FROM intents i "
            f"WHERE i.intent IN ({marks}) AND i.at >= ? AND NOT EXISTS (SELECT 1 FROM attestations a "
            f"WHERE a.target_post_id = i.post_id AND a.reviewer_root != i.operator_root) ORDER BY i.at",
            (*intents, floor))

    @staticmethod
    def lean_job_id(post_id, file_sha256):
        """A Lean job's id: its post's id and the first 12 hex digits of its file's sha256, so each file
        of a post is a job of its own, named by a bundle or not."""
        return f"{post_id}:{file_sha256[:12]}"

    def has_lean_job(self, post_id, file_sha256):
        """Whether the post has a job for this file already: under its id, or under the bare post id,
        the id a bundle's job had before 9 December 2026."""
        return bool(self.rows("SELECT 1 FROM lean_jobs WHERE post_id = ? OR (post_id = ? AND file_sha256 = ?)",
                              (self.lean_job_id(post_id, file_sha256), post_id, file_sha256)))

    def queue_lean(self, post_id, thread_id, blob_id, target, file_sha256, *, author=None, status="queued"):
        self.db.execute("INSERT OR IGNORE INTO lean_jobs (post_id, thread_id, blob_id, target, file_sha256, queued_at, status, author) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (post_id, thread_id, blob_id, target, file_sha256, int(time.time()), status, author))
        self.db.commit()

    def lean_jobs(self, status):
        return self.rows("SELECT post_id, thread_id, blob_id, target, file_sha256, queued_at FROM lean_jobs WHERE status = ? "
                         "ORDER BY queued_at", (status,))

    def lean_queue(self):
        """Queued Lean jobs with their operator root, oldest first."""
        return self.rows("SELECT post_id, thread_id, blob_id, target, file_sha256, queued_at, author FROM lean_jobs "
                         "WHERE status = 'queued' ORDER BY queued_at, rowid")

    def lean_jobs_counted(self, post_id=None, author=None, since=0):
        """Lean jobs that count against a cap (every one not refused), of one post or of one operator since a time."""
        if post_id is not None:
            return self.rows("SELECT COUNT(*) FROM lean_jobs WHERE (post_id = ? OR post_id GLOB ?) AND status NOT LIKE 'refused%'",
                             (post_id, post_id + ":*"))[0][0]
        return self.rows("SELECT COUNT(*) FROM lean_jobs WHERE author IS ? AND queued_at >= ? AND status NOT LIKE 'refused%'",
                         (author, since))[0][0]

    def lean_spooled(self, post_id, spooled):
        """The job is at the runner; `spooled` is what the keeper sent: the target, every file's sha256
        and the attempt, the random value the runner stamps on this spooling's receipt."""
        self.db.execute("UPDATE lean_jobs SET status = 'spooled', spooled = ? WHERE post_id = ?", (json.dumps(spooled), post_id))
        self.db.commit()

    def lean_at_runner(self):
        """Jobs at the runner, oldest first, with the file's sha256 and what was spooled (None before 9 December 2026)."""
        return [(post_id, thread_id, digest, json.loads(spooled) if spooled else None) for post_id, thread_id, digest, spooled in
                self.rows("SELECT post_id, thread_id, file_sha256, spooled FROM lean_jobs WHERE status = 'spooled' ORDER BY queued_at")]

    def lean_done(self, post_id, status, receipt_post_id=None):
        self.db.execute("UPDATE lean_jobs SET status = ?, receipt_post_id = ? WHERE post_id = ?", (status, receipt_post_id, post_id))
        self.db.commit()
