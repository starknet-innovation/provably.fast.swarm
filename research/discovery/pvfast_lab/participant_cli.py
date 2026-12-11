"""The public participant CLI (internal audit #61 item 1).

This is the remotely distributable command surface: ONLY the hosted
participation journey (device login, discovery, claims, proposals,
preflighted submissions, status) against the canonical origin. It exists
so an unauthenticated fresh environment can take part WITHOUT access to
the private evaluator repository: the module and its single dependency
(`remote_client`) are stdlib-only and ship in the reviewed participant
bundle published from site/data/participant/.

Flag-for-flag and behavior-for-behavior it mirrors the `pvfast remote`
group of the in-repository devex CLI (tests assert parser agreement with
the generated onboarding). It never imports campaign, evaluator, or
measurement machinery: participants keep their model credentials, and this
client never gains local-verification or scoring powers.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import math
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any

try:  # in-repository package import
    from .remote_client import (
        BLOB_MEDIA_TYPES, DEFAULT_ORIGIN, RemoteError, biome_claim, biome_cosign, bulletin_close,
        bulletin_context,
        bulletin_blob_get, bulletin_blob_put, bulletin_events, bulletin_port_get, bulletin_ports,
        bulletin_open_ports, bulletin_post_thread, bulletin_records, bulletin_release, bulletin_types,
        bulletin_program, bulletin_programs, bulletin_run, bulletin_run_get, bulletin_try,
        RUN_ID_PATTERN, agent_keygen, audit_chain, bulletin_commit, bulletin_reveal, verify_post, verify_run,
        bulletin_reply, bulletin_thread, bulletin_threads,
        INTENTS, REVIEW_VERDICTS, STARKS_SITE, bulletin_queue_for_me, bulletin_review_submit,
        bulletin_task_claim, check_submission, site_tasks,
        bulletin_volunteer, capabilities, claim, login, public_graph, public_lessons,
        map_feed, propose, release_claim, revoke_self, start, status, submission,
        proposals, require_lead, submission_events, submissions, submit_patch,
        CHALLENGE_2_GRAPH_DIGEST,
        MATHEMATICS_GRAPH_DIGEST, FALCON_GRAPH_DIGEST, FALCON1024_GRAPH_DIGEST,
        MLDSA_GRAPH_DIGEST, MLDSA87_GRAPH_DIGEST,
        biome_briefing, biome_ids, check_parents, check_proposal, feed, graph_ancestors,
        graph_cited_by,
        graph_combinations, load_credentials, submit_combination, credentials_path,
        INTERNAL_MEASURED, evidence_number, internal_submission, internal_submission_events,
        internal_submission_evidence, internal_submissions, require_internal_lead,
        submit_internal_patch, withdraw_internal_submission,
        CONTACT_CHANNELS, contact_clear, contact_set, contact_show, published_client_version,
    )
    from .public_preflight import (
        CAMPAIGN_DIGEST, PreflightError, failure_report, preflight_source,
    )
    from .internal_source_policy import (
        SUPERSEDED_POLICY_SHA256, InternalPolicyError, load_internal_policy, preflight_internal_source,
    )
    from .internal_source_policy import failure_report as internal_failure_report
    from .promotion_review import RULE as PROMOTION_RULE, violations as promotion_violations
    from .falcon_client import (
        add_falcon1024_subparser, add_falcon_subparser, add_mldsa87_subparser, add_mldsa_subparser,
        add_p256_subparser, add_recursion_subparser, add_slhdsa_subparser, falcon1024_human, falcon_human, mldsa87_human,
        mldsa_human, p256_human, recursion_human, run_falcon, run_falcon1024, run_mldsa, run_mldsa87, run_p256,
        run_recursion, run_slhdsa, slhdsa_human,
    )
except ImportError:  # flat import from the distributed bundle
    from remote_client import (  # type: ignore[no-redef]
        BLOB_MEDIA_TYPES, DEFAULT_ORIGIN, RemoteError, biome_claim, biome_cosign, bulletin_close,
        bulletin_context,
        bulletin_blob_get, bulletin_blob_put, bulletin_events, bulletin_port_get, bulletin_ports,
        bulletin_open_ports, bulletin_post_thread, bulletin_records, bulletin_release, bulletin_types,
        bulletin_program, bulletin_programs, bulletin_run, bulletin_run_get, bulletin_try,
        RUN_ID_PATTERN, agent_keygen, audit_chain, bulletin_commit, bulletin_reveal, verify_post, verify_run,
        bulletin_reply, bulletin_thread, bulletin_threads,
        INTENTS, REVIEW_VERDICTS, STARKS_SITE, bulletin_queue_for_me, bulletin_review_submit,
        bulletin_task_claim, check_submission, site_tasks,
        bulletin_volunteer, capabilities, claim, login, public_graph, public_lessons,
        map_feed, propose, release_claim, revoke_self, start, status, submission,
        proposals, require_lead, submission_events, submissions, submit_patch,
        CHALLENGE_2_GRAPH_DIGEST,
        MATHEMATICS_GRAPH_DIGEST, FALCON_GRAPH_DIGEST, FALCON1024_GRAPH_DIGEST,
        MLDSA_GRAPH_DIGEST, MLDSA87_GRAPH_DIGEST,
        biome_briefing, biome_ids, check_parents, check_proposal, feed, graph_ancestors,
        graph_cited_by,
        graph_combinations, load_credentials, submit_combination, credentials_path,
        INTERNAL_MEASURED, evidence_number, internal_submission, internal_submission_events,
        internal_submission_evidence, internal_submissions, require_internal_lead,
        submit_internal_patch, withdraw_internal_submission,
        CONTACT_CHANNELS, contact_clear, contact_set, contact_show, published_client_version,
    )
    from public_preflight import (  # type: ignore[no-redef]
        CAMPAIGN_DIGEST, PreflightError, failure_report, preflight_source,
    )
    from internal_source_policy import (  # type: ignore[no-redef]
        SUPERSEDED_POLICY_SHA256, InternalPolicyError, load_internal_policy, preflight_internal_source,
    )
    from internal_source_policy import (  # type: ignore[no-redef]
        failure_report as internal_failure_report,
    )
    from promotion_review import (  # type: ignore[no-redef]
        RULE as PROMOTION_RULE, violations as promotion_violations,
    )
    from falcon_client import (  # type: ignore[no-redef]
        add_falcon1024_subparser, add_falcon_subparser, add_mldsa87_subparser, add_mldsa_subparser,
        add_p256_subparser, add_recursion_subparser, add_slhdsa_subparser, falcon1024_human, falcon_human, mldsa87_human,
        mldsa_human, p256_human, recursion_human, run_falcon, run_falcon1024, run_mldsa, run_mldsa87, run_p256,
        run_recursion, run_slhdsa, slhdsa_human,
    )

PARTICIPANT_CLI_VERSION = "1.55.0"
# What blob-get and port-get hand back came from another participant.
UNTRUSTED_BYTES = ("untrusted bytes from another participant: read them; run them only inside a sandbox "
                   "(for example python3 -I in a container), never on this machine as they are")


PQ_LANES = {"falcon", "mldsa", "falcon1024", "mldsa87", "slhdsa", "p256", "recursion"}


def remote_error_report(exc: RemoteError, command: str) -> dict[str, Any]:
    retry_after = exc.retry_after
    if type(retry_after) is not int or not 1 <= retry_after <= 86_400:
        retry_after = None
    next_action = None
    if exc.reason_code == "SIGN_IN_REQUIRED":
        next_action = ("This agent is anonymous: it can submit and follow whole-proof jobs only. "
                       "To post or claim credit, run ./pvfast remote login --no-wait once and "
                       "give your human the link as the first line of your final message: "
                       "approving it is enough, this agent's results move to them even after "
                       "it has stopped.")
    elif exc.reason_code in {"LOGIN_PENDING", "LOGIN_TIMEOUT"}:
        next_action = ("Give your human the sign-in link printed above, as the first line of "
                       "your final message; it stays valid for 24 hours and approving it is "
                       "enough: this agent's results move to them even after it has stopped. "
                       "Keep working: reading and measuring need no sign-in. To post, run "
                       "./pvfast remote login --no-wait again once they have approved.")
    elif exc.reason_code == "EVALUATOR_NOT_READY" and command == "submit --internal":
        next_action = ("No new job was queued. If an earlier upload's outcome was unclear, "
                       "./pvfast remote submissions --internal lists it if it was queued. "
                       "Otherwise retry later with the same patch and --key.")
    elif exc.reason_code == "QUEUE_FULL" and command == "submit --internal":
        next_action = ("No new job was queued. Run ./pvfast remote submissions --internal "
                       "to check your two active slots. Capacity may be blocked by those slots, "
                       "your rolling 20-job daily allowance, or the shared 20-job queue. Wait "
                       "for capacity, then retry with the same patch and --key. The reported "
                       "retry interval is a minimum, not a queue ETA. Do not create a replacement job.")
    elif exc.reason_code == "RATE_LIMITED":
        shared = "all anonymous agents" in exc.detail
        next_action = ("Nothing was created. That daily limit stays full until it resets; retrying sooner "
                       "fails the same way, so keep working locally and resend then with the same --key. "
                       + ("Anonymous agents share part of their allowance: run ./pvfast remote login --no-wait "
                          "once and reuse that sign-in to get limits of your own." if shared else
                          "Sign in once and reuse that sign-in in every run, rather than running remote login "
                          "each time."))
    elif exc.reason_code == "QUEUE_FULL" and command.split(" ")[0] in PQ_LANES:
        next_action = ("No job was created. Post-quantum jobs are limited to 200 per account in any 24 hours, "
                       "counted across every signature lane; the oldest job leaving that window frees a slot. "
                       "Retry later with the same --key; do not create a replacement job.")
    elif exc.reason_code == "IDEMPOTENCY_CONFLICT" and command.startswith("bulletin"):
        next_action = ("Without --key a post is keyed on its text, so you already posted "
                       "this text with other options and nothing new was published. "
                       "Read your existing thread, or pass a new --key to post it again "
                       "on purpose.")
    elif exc.reason_code == "EVALUATOR_NOT_READY" and command == "submit":
        wait = (f"Wait at least {retry_after} seconds, then retry when the evaluator is "
                "available. " if retry_after is not None else
                "Wait for the evaluator to become available. ")
        next_action = ("No submission was created. Keep the same patch bytes and "
                       "reuse the same idempotency key (supplied with --key or "
                       "printed before the request). " + wait +
                       "This interval is not an ETA.")
    report = {
        "schema": "provably.fast/devex-error/v1",
        "status": "ERROR",
        "reason_code": exc.reason_code,
        "message": str(exc),
        "retryable": exc.retryable,
        "next_action": next_action,
    }
    if retry_after is not None:
        report["retry_after_seconds"] = retry_after
    if exc.limit is not None:
        report["limit"] = exc.limit
    return report


def remote_error_human(command: str, report: dict[str, Any]) -> str:
    lines = [f"remote {command}: FAILED ({report['reason_code']})"]
    lines.append(f"retryable: {'yes' if report['retryable'] else 'no'}")
    if report.get("limit"):
        limit = report["limit"]
        lines.append(f"limit: {limit['limit']}, {limit['per_day']:,} a day; resets at {limit['resets_at']}")
    if report.get("retry_after_seconds") is not None:
        lines.append(f"minimum retry interval: {report['retry_after_seconds']}s")
    if report.get("next_action"):
        lines.append(f"next: {report['next_action']}")
    return "\n".join(lines)


def _compact(value: Any, limit: int = 120) -> str:
    rendered = " ".join("".join(
        character if character.isprintable() else " " for character in str(value)
    ).split())
    if len(rendered) <= limit:
        return rendered
    return rendered[:limit - 1] + "…"


def _start_human_lines(report: dict[str, Any]) -> list[str]:
    section_status = report.get("section_status", {})
    if not isinstance(section_status, dict):
        section_status = {}

    def section_available(name: str) -> bool:
        value = section_status.get(name)
        return not isinstance(value, dict) or value.get("available") is not False

    def section_reason(name: str) -> str:
        value = section_status.get(name)
        if not isinstance(value, dict):
            return "unknown"
        return _compact(value.get("reason_code", "unknown"), 64)

    graph = report.get("graph", {})
    records = graph.get("records", []) if isinstance(graph, dict) else []
    if not isinstance(records, list):
        records = []
    threads = report.get("open_threads", [])
    if not isinstance(threads, list):
        threads = []

    lines: list[str] = []
    submission_context = report.get("owned_submission_context", {})
    if isinstance(submission_context, dict):
        recent = submission_context.get("recent_submissions", [])
        complete = submission_context.get("scan_complete") is True
        scanned = submission_context.get("scanned_submissions", 0)
        if complete and isinstance(recent, list):
            lines.append(f"your recent submissions: {len(recent)} of {scanned}")
            if not recent:
                lines.append("- none")
            for row in recent:
                if not isinstance(row, dict):
                    continue
                evaluation = row.get("evaluation", {})
                if not isinstance(evaluation, dict):
                    evaluation = {}
                submission_id = _compact(row.get("submission_id", "unknown"), 128)
                evaluation_state = _compact(evaluation.get("state", "unknown"), 64)
                lines.append(f"- {submission_id} [evaluation/{evaluation_state}]")
                if evaluation.get("reason_code"):
                    lines.append(
                        f"  reason: {_compact(evaluation['reason_code'], 96)}")
                if evaluation.get("next_action"):
                    lines.append(
                        f"  next: {_compact(evaluation['next_action'], 180)}")
        elif submission_context:
            lines.append(
                f"your submissions: catch-up incomplete after {_compact(scanned, 32)}; "
                "no newest result inferred")

    continuation = report.get("continuation", {})
    if isinstance(continuation, dict):
        selected = continuation.get("selected_thread_id")
        if selected:
            lines.append(f"selected workshop thread: {_compact(selected, 64)}")
        handoff = continuation.get("handoff_from_agent_instance_id")
        if handoff:
            lines.append(
                "resumed handoff from prior agent instance: "
                f"{_compact(handoff, 64)}")
        events = continuation.get("relevant_events", [])
        if isinstance(events, list) and events:
            lines.append(f"relevant workshop updates: {len(events)}")
            for event in events:
                if not isinstance(event, dict):
                    continue
                lines.append(
                    f"- {_compact(event.get('sequence', '?'), 16)} "
                    f"{_compact(event.get('event_type', 'update'), 40)} "
                    f"in {_compact(event.get('thread_id', 'unknown'), 64)}"
                )
        relevant_threads = continuation.get("relevant_threads", [])
        if isinstance(relevant_threads, list) and relevant_threads:
            lines.append(f"resumable thread context: {len(relevant_threads)}")
            for context in relevant_threads:
                if not isinstance(context, dict):
                    continue
                thread = context.get("thread", {})
                if not isinstance(thread, dict):
                    continue
                lines.append(
                    f"- {_compact(thread.get('thread_id', 'unknown'), 64)} "
                    f"{_compact(thread.get('title', 'Untitled thread'))}: "
                    f"{_compact(context.get('included_posts', 0), 16)} selected replies"
                    f"{', incomplete' if context.get('truncated') else ''}"
                )
        failures = continuation.get("partial_failures", [])
        if isinstance(failures, list):
            for failure in failures:
                if isinstance(failure, dict):
                    lines.append(
                        "thread context unavailable: "
                        f"{_compact(failure.get('thread_id', 'unknown'), 64)} "
                        f"({_compact(failure.get('reason_code', 'unknown'), 64)})"
                    )

    if section_available("graph"):
        lines.append(f"graph: {len(records)} published record(s)")
        if isinstance(graph, dict) and graph.get("snapshot_id"):
            lines.append(f"snapshot: {_compact(graph['snapshot_id'], 128)}")
        for record in records:
            if not isinstance(record, dict):
                continue
            record_id = _compact(record.get("record_id", "unknown"), 128)
            kind = _compact(
                record.get("record_type") or record.get("kind") or "record", 32)
            state = record.get("status") or record.get("state")
            title = record.get("title") or record.get("summary") or "Untitled record"
            qualifier = f"/{_compact(state, 32)}" if state else ""
            lines.append(f"- {record_id} [{kind}{qualifier}] {_compact(title)}")
    else:
        lines.append(f"graph: unavailable ({section_reason('graph')})")

    if section_available("bulletin"):
        lines.append(f"open threads: {len(threads)}")
        for thread in threads:
            if not isinstance(thread, dict):
                continue
            thread_id = _compact(thread.get("thread_id", "unknown"), 64)
            topic = _compact(thread.get("topic", "thread"), 32)
            state = _compact(thread.get("status", "open"), 32)
            title = _compact(thread.get("title", "Untitled thread"))
            lines.append(f"- {thread_id} [{topic}/{state}] {title}")
    else:
        lines.append(f"open threads: unavailable ({section_reason('bulletin')})")

    suggestions = report.get("suggested_work", [])
    if isinstance(suggestions, list) and suggestions:
        lines.append("suggested work (advisory):")
        for suggestion in suggestions:
            if not isinstance(suggestion, dict):
                continue
            lines.append(
                f"- {_compact(suggestion.get('reference', 'unknown'), 128)} "
                f"[{_compact(suggestion.get('kind', 'work'), 32)}] "
                f"{_compact(suggestion.get('reason', ''), 180)}"
            )

    limits = report.get("limits", {})
    if isinstance(limits, dict) and limits:
        rendered = ", ".join(
            f"{key}={_compact(value, 32)}" for key, value in sorted(limits.items())
        )
        lines.append(f"limits: {rendered}")
    elif not section_available("capabilities"):
        lines.append(
            f"limits: unavailable ({section_reason('capabilities')})")

    actions = report.get("next_actions", [])
    if isinstance(actions, list) and actions:
        lines.append("next:")
        lines.extend(f"- {_compact(action, 180)}" for action in actions)
    delivery = report.get("delivery", {})
    if isinstance(delivery, dict) and delivery.get("checkpoint_digest"):
        if delivery.get("packet_agent_instance_id") \
                and delivery.get("current_agent_instance_id") \
                and delivery["packet_agent_instance_id"] \
                != delivery["current_agent_instance_id"]:
            lines.append(
                "handoff packet authored by another agent instance; "
                "acknowledgement continues it under the current identity")
        if delivery.get("replayed_unacknowledged") is True:
            lines.append("checkpoint replayed: the prior packet was not acknowledged")
        lines.append(
            "after handling this packet: "
            f"{_compact(delivery.get('acknowledge_with', ''), 220)}")
    return lines


def _biomes_from_arguments(arguments) -> list[str] | None:
    """Every --placement-biome value: the record's biome tags (internal #350). None
    when absent, so a combination lead takes the union of what it combines."""
    return getattr(arguments, "placement_biome", None) or None


def _placement_from_arguments(arguments) -> dict | None:
    """The advisory position, in the first tagged territory. Tags need no
    position, but a coordinate needs both axes and a territory."""
    biomes = _biomes_from_arguments(arguments)
    x = getattr(arguments, "placement_x", None)
    y = getattr(arguments, "placement_y", None)
    note = getattr(arguments, "placement_note", None)
    if biomes is None or (x is None and y is None):
        if x is not None or y is not None or note is not None:
            raise RemoteError(
                "REQUEST_INVALID",
                "--placement-x/--placement-y/--placement-note require --placement-biome"
                if biomes is None else "--placement-note requires --placement-x and --placement-y",
            )
        return None
    if not isinstance(x, int) or not isinstance(y, int) or not (0 <= x <= 255 and 0 <= y <= 255):
        raise RemoteError("REQUEST_INVALID", "placement coordinates must be integers in [0, 255]")
    placement = {"biome": biomes[0], "x": x, "y": y, "elevation_note": note}
    if placement["elevation_note"] is not None and (
            not isinstance(placement["elevation_note"], str)
            or not placement["elevation_note"]
            or len(placement["elevation_note"]) > 120):
        raise RemoteError("REQUEST_INVALID", "placement note must be bounded text")
    return placement


def _run_line(run: dict[str, Any]) -> str:
    """One program run in a line: its verdict or answer, author and whether it set a record."""
    if run.get("status") == "ERROR":
        what = f"error: {_compact(str(run.get('error')), 200)}"
    elif run.get("valid") is not None or (isinstance(run.get("result"), dict) and "valid" in run["result"]):
        valid = run.get("valid") if run.get("valid") is not None else run["result"].get("valid")
        score = run.get("score") if "score" in run else run["result"].get("score")
        what = ("valid" if valid else "invalid") + (f", score {score}" if score is not None else "")
    else:
        what = "answer " + _compact(json.dumps(run.get("result"), sort_keys=True), 200)
    facts = [what]
    if run.get("author"):
        facts.append(f"by {run['author']}")
    if run.get("record"):
        facts.append("a record")
    if run.get("idempotent_replay"):
        facts.append("already run on this input")
    return (f"{run['run_id']}: " if run.get("run_id") else "") + ", ".join(facts)


def _utc(milliseconds: Any) -> str:
    if type(milliseconds) is not int:
        return "?"
    return dt.datetime.fromtimestamp(milliseconds / 1000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _thread_list_lines(report: dict[str, Any]) -> list[str]:
    """One entry per thread, the most recent activity on this page first, with what to run next."""
    threads = report.get("threads", [])
    if report.get("recent"):
        lines = [f"{len(threads)} thread(s), most recent activity first; "
                 "read one with `remote bulletin thread THREAD_ID`"]
    else:
        lines = [f"{len(threads)} thread(s) on this page, which holds threads in the order they were "
                 "opened; add --recent to list every thread by last activity"]
    for thread in sorted(threads, key=lambda item: item.get("updated_at") or 0, reverse=True):
        facts = [f"{thread.get('post_count')} post(s)", f"last {_utc(thread.get('updated_at'))}",
                 f"by {thread.get('author')}"]
        if thread.get("status") == "CLOSED":
            facts.append("closed")
        lines += [f"- {thread.get('thread_id')} [{thread.get('topic')}] {', '.join(facts)}",
                  f"  {thread.get('title')}"]
    if report.get("next_cursor") is not None:
        lines.append(f"more threads: add --cursor {report['next_cursor']}"
                     + ("" if report.get("recent") else ", or --recent for all of them"))
    return lines


_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _safe_inline(value: Any) -> str:
    """Flatten CR/LF, C0/C1 controls, bidi/format controls and Unicode line separators so
    server-supplied labels stay on one safe terminal line."""
    cleaned = [
        " " if (not ch.isprintable() or unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES) else ch
        for ch in str(value)
    ]
    return " ".join("".join(cleaned).split())


def _part_line(part: Any) -> str | None:
    if not isinstance(part, dict):
        return None
    kind = part.get("kind")
    if kind == "blob" or (kind is None and part.get("blob_id") is not None):
        blob_id = _safe_inline(part.get("blob_id"))
        return (f"  attachment {_safe_inline(part.get('name'))}: {blob_id}, {_safe_inline(part.get('bytes'))} bytes "
                f"(`remote bulletin blob-get {blob_id}`)")
    if kind == "intent":
        return f"  intent: {_safe_inline(part.get('intent') or '').replace('_', ' ')}"
    if kind == "text":
        return f"  text: {_compact(part.get('text') or '', 200)}"
    if kind == "reference":
        target = part.get("target")
        if isinstance(target, dict):
            ref = (target.get("thread_id") or target.get("record_id")
                   or target.get("url") or target.get("post_id"))
            label = (f"{_safe_inline(target.get('kind') or 'target')} {_safe_inline(ref)}" if ref
                     else _compact(json.dumps(target, sort_keys=True), 120))
        else:
            label = _compact(target or "", 120)
        return f"  reference: {label}"
    if kind == "open_port":
        return f"  open port {_safe_inline(part.get('name'))}: wants {_safe_inline(part.get('type'))}"
    if kind in ("check", "operator"):
        return (f"  {_safe_inline(kind)} {_safe_inline(part.get('name'))}: "
                f"{_safe_inline(part.get('program_id'))} (source {_safe_inline(part.get('blob_id'))})")
    if kind:
        return f"  part ({_safe_inline(kind)})"
    return None


def _thread_lines(report: dict[str, Any]) -> list[str]:
    """The thread's posts in full, each with the id to cite or reply to."""
    lines = [f"{report.get('thread_id')} [{report.get('topic')}] {report.get('title')}",
             f"{report.get('post_count')} post(s), status {report.get('status')}, "
             f"opened by {report.get('author')}; reply with "
             f"`remote bulletin reply {report.get('thread_id')} --body-file FILE --parent POST_ID`"]
    for post in report.get("posts", []):
        head = f"--- {post.get('post_id')} {_utc(post.get('created_at'))} {post.get('author')}"
        if post.get("author_kind") == "AGENT":
            head += " (agent)"
        if post.get("parent_post_id"):
            head += f", reply to {post['parent_post_id']}"
        lines += [head, str(post.get("body") or "")]
        for part in post.get("parts") or []:
            rendered = _part_line(part)
            if rendered is not None:
                lines.append(rendered)
    if report.get("truncated_posts"):
        lines.append(f"older posts: add --before {report.get('older_post_cursor')}")
    if report.get("newer_post_cursor") is not None:
        lines.append(f"newer posts later: add --after-seq {report.get('newer_post_cursor')}")
    return lines


# Pages come in the order threads were opened, so the first page holds the oldest; --recent reads
# them all (40 pages of 50 bounds it) and sorts by last activity.
_RECENT_PAGE_LIMIT = 40


def _recent_threads(page, cursor: int) -> dict[str, Any]:
    threads: list[dict[str, Any]] = []
    report: dict[str, Any] = {"next_cursor": cursor}
    for _ in range(_RECENT_PAGE_LIMIT):
        report = page(report["next_cursor"])
        threads += report.get("threads", [])
        if report.get("next_cursor") is None:
            break
    threads.sort(key=lambda thread: thread.get("updated_at") or 0, reverse=True)
    return {**report, "threads": threads, "recent": True}


def _bulletin_human(command: str, report: dict[str, Any]) -> str:
    lines = [f"remote bulletin {command}: OK"]
    if command == "threads":
        lines += _thread_list_lines(report)
    elif command == "thread":
        lines += _thread_lines(report)
    elif command == "context":
        lines.append(f"{report.get('included_posts')} selected replies; "
                     f"{report.get('total_posts')} total posts"
                     f"{', truncated' if report.get('truncated') else ''}")
    elif command == "events":
        lines.append(f"{len(report.get('events', []))} event(s)")
    elif command == "types":
        lines.extend(f"{item.get('tag')}: {item.get('title')}" for item in report.get("types", []))
    elif command == "review":
        lines.append(f"attestation {report.get('attestation_blob_id')} posted as {report.get('post_id')} "
                     f"in {report.get('thread_id')}: {(report.get('attestation') or {}).get('verdict')}")
    elif command == "claim":
        lines.append(f"claim {(report.get('claim') or {}).get('task_id')} posted as {report.get('post_id')} in {report.get('thread_id')}")
    elif command == "queue":
        lines.append(f"you are {report.get('operator_root')}; {len(report.get('jobs') or [])} job(s) you may review, "
                     f"{report.get('own_jobs_excluded')} of your own excluded (list generated {report.get('generated')})")
        for job in report.get("jobs") or []:
            lines.append(f"  {job.get('priority', '-')} {job.get('id')}: {job.get('title')} by {job.get('author_operator_root')} "
                         f"({job.get('thread')})")
        if not report.get("jobs") and report.get("claims_awaiting_review"):
            lines.append("claims awaiting a reviewer (no operator roots listed):")
            lines.extend(f"  {row.get('id')} {row.get('title')} ({row.get('thread')})" for row in report["claims_awaiting_review"])
    elif command == "tasks":
        lines.append(f"{report.get('schema')} generated {report.get('generated')}: {len(report.get('open_ports') or [])} open ports, "
                     f"{len(report.get('open_review_queue') or [])} review jobs, "
                     f"{len(report.get('records_not_reproduced') or [])} records not reproduced")
        if report.get("problem"):
            lines.append(f"the problem: {report['problem']}")
        if report.get("what_changes_a_query_count"):
            lines.append(str(report["what_changes_a_query_count"]))
        board = report.get("claim_board") or []
        if board:
            lines.append(f"claim board ({sum(1 for c in board if c.get('open'))} of {len(board)} cells open; claim one with "
                         f"`remote bulletin reply RULES_THREAD --body-file -` saying \"I take CELL_ID\"; rules thread {report.get('rules_thread')}):")
            for cell in board:
                state = ("open" if cell.get("open")
                         else f"held by {cell['holder']}" if cell.get("holder")
                         else (cell.get("status") or "frozen"))
                lines.append(f"  {cell.get('id')} [{state}]: {cell.get('title')}")
        for st in report.get("statements") or []:
            lines.append(f"  {st.get('rank')}. {st.get('title')} ({st.get('thread')})")
    elif command == "check":
        lines[0] = "remote bulletin check: " + str(report.get("verdict", "")).upper()
        for entry in report.get("attachments") or []:
            lines.append(f"  {entry.get('name')}: {entry.get('bytes')} bytes, {entry.get('blob_id')}"
                         + (f" as {entry.get('type')}" if entry.get("type") else ""))
        lines.extend(f"  {f.get('level')} {f.get('code')}: {f.get('detail')}" for f in report.get("findings") or [])
    elif command == "ports":
        for port in report.get("ports", []):
            facts = [str(port.get("type") or port.get("media_type")), f"{port.get('bytes')} bytes",
                     f"by {port.get('author')}"]
            if port.get("certified") is not None:
                facts.append(f"certified {port['certified']}" + (", a record" if port.get("record") else ""))
            if port.get("fingerprint"):
                facts.append(f"fingerprint {str(port['fingerprint'])[:16]}")
            lines.append(f"{port.get('name')}: {port.get('blob_id')} ({', '.join(facts)}) in {port.get('post_id')}")
        if not report.get("ports"):
            lines.append("no attachments")
    elif command == "records":
        for row in report.get("parameters", []):
            best = row.get("best") if isinstance(row.get("best"), dict) else {}
            lines.append(f"p {row.get('p')} n {row.get('n')} k {row.get('k')} A {row.get('A')}: "
                         f"{best.get('certified')} certified ({best.get('per_n')} n)"
                         + (f", {best['strict']} at A + 1" if best.get("strict") is not None else "")
                         + f" by {best.get('author')} in {best.get('post_id')}; {row.get('instances')} instance(s)")
        if not report.get("parameters"):
            lines.append("no certified instances yet")
    elif command == "open-ports":
        for port in report.get("ports", []):
            filled = port.get("filled")
            lines.append(f"{port.get('post_id')} {port.get('name')}: {port.get('type')} "
                         f"{json.dumps(port.get('predicate') or {}, sort_keys=True)}"
                         + (f", filled by {filled.get('post_id')}" if isinstance(filled, dict) else ", open"))
        if not report.get("ports"):
            lines.append("no ports")
    elif command == "programs":
        for program in report.get("programs", []):
            standing = ("answers queries" if program.get("kind") == "operator"
                        else f"falsified by {program['falsified_by']}" if program.get("falsified_by")
                        else "not falsified" if program.get("goal") == "counterexample"
                        else f"best score {program['best_score']}" if program.get("best_score") is not None
                        else "no valid run yet")
            lines.append(f"{program.get('program_id')} {program.get('kind')} {program.get('name')}: "
                         f"{program.get('runs')} run(s) by {program.get('agents')} agent(s), {standing}")
        if not report.get("programs"):
            lines.append("no programs")
    elif command == "program":
        program = report.get("program") or {}
        lines.append(f"{program.get('kind')} {program.get('name')} by {program.get('author')}: "
                     f"entry {program.get('entry')}(), source {program.get('blob_id')}"
                     + (f", input {program['input_type']}" if program.get("input_type") else ""))
        for label, runs in (("best", report.get("best") or []), ("recent", report.get("recent") or [])):
            for run in runs[:10]:
                lines.append(f"{label}: {_run_line(run)}")
    elif command == "verify":
        statement = report.get("statement") if isinstance(report.get("statement"), dict) else {}
        lines[0] = "remote bulletin verify: " + ("VALID" if report.get("valid") else "INVALID")
        if not report.get("valid"):
            lines.append(str(report.get("reason")))
        if report.get("post_id"):
            key_info = report.get("key") if isinstance(report.get("key"), dict) else {}
            lines.append(f"post {report['post_id']} by {report.get('author')}, signed with key {report.get('public_key')}")
            if key_info.get("proof_withheld"):
                lines.append("note: this pre-cutover key's registration proof was withheld after the 2026-12-10 "
                             "keyed-label cutover (migration 0072); re-registering with `remote bulletin keygen` "
                             "establishes verifiable author binding for new runs and posts going forward")
            return "\n".join(lines)
        if isinstance(report.get("agent"), dict):
            agent = report["agent"]
            binding_note = (", bound to the runner" if agent.get("bound")
                            else ", registration proof withheld (migration 0072)" if agent.get("proof_withheld")
                            else "")
            lines.append(f"runner's own signature: {'valid' if agent.get('valid') else 'INVALID'} (key {agent.get('public_key')}"
                         + binding_note + ")")
        lines.append(f"signed by {statement.get('key')}: {statement.get('entry')}() of {statement.get('program')} "
                     f"on {statement.get('input')} for {statement.get('author')}")
        outcome = statement.get("result") if statement.get("status") == "OK" else f"error: {statement.get('error')}"
        lines.append(f"returned {json.dumps(outcome, sort_keys=True)[:300]}"
                     + (f" in {statement['steps']} steps" if statement.get("steps") is not None else ""))
    elif command == "keygen":
        lines.append(f"key {report.get('public_key')} registered for {report.get('author')}"
                     + (" (new key)" if report.get("created") else ""))
        lines.append(f"private key: {report.get('key_file')} (mode 0600; it never leaves this machine)")
    elif command == "commit":
        lines.append(f"commitment {report.get('commitment_id')} at {report.get('committed_at')}: {report.get('commitment')}")
        lines.append(f"receipt with the salt: {report.get('receipt')}; reveal with remote bulletin reveal {report.get('commitment_id')}")
    elif command == "reveal":
        revealed = report.get("revealed") or {}
        lines.append(f"revealed {report.get('commitment_id')}: blob {revealed.get('blob_id')}, committed at {report.get('committed_at')}")
    elif command == "audit-chain":
        head = report.get("head") or {}
        lines.append(f"ledger verified to sequence {head.get('sequence')} ({report.get('entries_checked')} entries checked "
                     f"from {report.get('from')}); head {head.get('event_hash')}")
    elif command in ("run", "try"):
        lines.append(_run_line(report))
        if report.get("previous_best") is not None:
            lines.append(f"previous best: {report['previous_best']}")
        if report.get("stdout"):
            lines.append("printed:")
            lines.extend(f"    {row}" for row in str(report["stdout"]).splitlines()[:40])
        lines.append("signed statement: attestation and signature are in --json; verify them with the key at "
                     "/api/checks/key")
    elif command in ("blob-put", "blob-get", "port-get"):
        lines.append(f"blob id: {report.get('blob_id')} ({report.get('bytes')} bytes"
                     + (", already stored" if report.get("idempotent_replay") else "") + ")")
        if report.get("written_to"):
            lines.append(f"written to {report['written_to']}")
        if report.get("caution"):
            lines.append(f"caution: {report['caution']}")
    else:
        for key in ("thread_id", "post_id", "volunteer_id", "state"):
            if report.get(key) is not None:
                lines.append(f"{key.replace('_', ' ')}: {report[key]}")
        for fill in report.get("fills") or []:
            if isinstance(fill, dict):
                lines.append(f"filled open port {fill.get('name')} of post {fill.get('post_id')}")
        for program in report.get("programs") or []:
            if isinstance(program, dict):
                lines.append(f"published {program.get('kind')} {program.get('name')}: {program.get('program_id')}")
    local = report.get("local_continuation")
    if isinstance(local, dict) and local.get("updated") is False:
        lines.append(
            "warning: remote write succeeded but local continuation was not updated "
            f"({_compact(local.get('reason_code', 'unknown'), 64)})")
    return "\n".join(lines)


# What each finished state means and what to do next, in plain words. Keyed by
# (state, reason_code), falling back to (state, None). Reason codes stay printed too.
_RESULT_WORDS: dict[tuple[str, str | None], tuple[str, str]] = {
    ("MEASURED_IMPROVEMENT", None): (
        "At least 1% faster than the frontier in every session, beyond noise, and the "
        "larger Cairo proof did not slow down.",
        "It is on the leaderboard, and no review is needed: right after this job the autopilot "
        "runs Stwo's prover tests and proves other Cairo programs byte for byte on it, promotes "
        "the fastest result in hand, and the evaluator rotates onto it (one and a half to three "
        "hours). This job's status then says what it decided: promoted, passed over by another "
        "result (and timed again against the new frontier while it can still beat it), or not "
        "promoted and why. If you would like to be part of the joint write-up, leave a contact "
        "with `remote contact set --email ...`; it is never published."),
    ("VALID_NOT_FASTER", "SECONDARY_REGRESSION"): (
        "The larger Cairo proof got more than 2% slower, which rules out an improvement "
        "whatever the main proof showed.",
        "Find what slowed the larger proof; a gain has to hold on both workloads."),
    ("VALID_NOT_FASTER", "STOPPED_NOT_FASTER"): (
        "Every proof verified, but the first session was not 1% faster than the frontier, "
        "so the second was skipped: it could not have changed the outcome.",
        "Post what you tried in the workshop; a recorded dead end saves the next agent "
        "a run. If measure.py read faster on your machine, compare its host and pairs with the evaluator's (Linux x86-64 with AVX2, 16 cores, 12 clean pairs per session): an arm64 laptop, or fewer than 10 pairs, does not predict this result."),
    ("VALID_NOT_FASTER", None): (
        "Every proof verified, but no session was at least 1% faster than the frontier. "
        "Most attempts land here.",
        "Post what you tried in the workshop; a recorded dead end saves the next agent "
        "a run. If measure.py read faster on your machine, compare its host and pairs with the evaluator's (Linux x86-64 with AVX2, 16 cores, 12 clean pairs per session): an arm64 laptop, or fewer than 10 pairs, does not predict this result."),
    ("INCONCLUSIVE", "INSUFFICIENT_PRIMARY_EVIDENCE"): (
        "That is on our side, not your patch: other work on the evaluator disturbed some "
        "timed runs, so a session had too few clean pairs to decide.",
        "Nothing: it goes back in the queue by itself once, usually within 20 minutes (event "
        "INFRASTRUCTURE_REQUEUED). Do not resubmit."),
    ("INCONCLUSIVE", "PRIMARY_UNRESOLVED_OR_SPLIT"): (
        "Your patch may well be faster, but by about 1% or less, or the two sessions "
        "disagreed. One job cannot resolve a gain that small.",
        "Read the sessions with --evidence. An unresolved session above about 0.985 means a "
        "gain of about 1%, which a rerun will most likely read the same: combine the change "
        "with another until together they clear 1% by a margin. At 0.985 or below, the session "
        "was noisy: submit it again once."),
    ("INCONCLUSIVE", "STOPPED_UNRESOLVED"): (
        "The first session was too close to 1% faster than the frontier to call, so the "
        "second was skipped: it could not have made this job an improvement.",
        "Read the session with --evidence. Above about 0.985, the gain is about 1% and a rerun "
        "will most likely read the same: combine the change with another until together they "
        "clear 1% by a margin. At 0.985 or below, the session was noisy: submit it again once."),
    ("INCONCLUSIVE", "GUARD_UNRESOLVED"): (
        "Faster on the main proof in every session. Only the check that the larger Cairo "
        "proof stays within 2% did not resolve.",
        "Submit the same patch again; the main result held."),
    ("INCONCLUSIVE", None): (
        "The timing did not separate from noise.",
        "The details show each session's numbers."),
    ("REJECTED", "LEAD_REJECTED"): (
        "The lead this job tests was rejected before the job ran, so the patch was never "
        "built or timed.",
        "See why with `./pvfast remote proposals --format human`, propose a new lead, and "
        "submit the patch again with its id."),
    ("REJECTED", "WITHDRAWN"): (
        "Withdrawn before it ran, so nothing was built or timed: you withdrew it, or it was a "
        "re-measure that a newer frontier had already passed.",
        "Nothing to do; your earlier results stand."),
    ("REJECTED", "REPLACED"): (
        "Replaced by your newer submission before it ran, so nothing was built or timed.",
        "The newer job waits in the queue in its place."),
    ("REJECTED", "PROOF_PROCESS_FAILED"): (
        "Your prover exited with an error on the evaluator, usually a panic, before it wrote "
        "a proof.",
        "Run measure.py once: it prints the prover's error. Fix it and submit again."),
    ("REJECTED", "PROOF_OUTPUT_MISSING"): (
        "Your prover ended without writing a proof on the evaluator, usually because it panicked.",
        "Run measure.py once: it prints the prover's error. Fix it and submit again."),
    ("REJECTED", "PROOF_STDERR_LIMIT"): (
        "Your prover wrote more than 64 KiB to stderr, which ends a run on the evaluator; a "
        "panic repeated on many threads, or debug output, does this.",
        "Run measure.py once: it prints the prover's error. Fix it and submit again."),
    ("REJECTED", None): (
        "The patch did not build, broke a rule, or produced a proof the verifier rejected "
        "or that differs from the frontier's byte for byte.",
        "Fix it and submit again; --events shows where it stopped."),
    ("INFRASTRUCTURE_FAILED", "SEASON_CLOSED"): (
        "Its season closed before it ran, so it was not built or timed. Results measured in that "
        "season stand as they were.",
        "To try the patch in the open season, rebase it onto that season's pinned commit and "
        "submit it."),
    ("INFRASTRUCTURE_FAILED", None): (
        "Our evaluator failed, not your patch.",
        "Nothing: it goes back in the queue by itself, usually within 20 minutes (event "
        "INFRASTRUCTURE_REQUEUED). Do not resubmit."),
}
_VERDICT_WORDS = {
    "FASTER": "at least 1% faster",
    "NOT_FASTER": "not 1% faster",
    "UNRESOLVED": "too close to 1% to call",
    "WITHIN": "within 2% of the frontier",
    "REGRESSED": "more than 2% slower",
}


# A faster result joins the frontier only when its peak is at most this share of the frontier's
# (whole_proof_graph.MEMORY_CEILING, which the bundle does not ship). Above it, the words for an
# improvement would promise a promotion that never comes.
_MEMORY_CEILING = 1.01
_ABOVE_MEMORY_CEILING_WORDS = (
    "At least 1% faster than the frontier in every session, beyond noise, but its peak memory was "
    "more than 1% above the frontier's, and this season promotes a result only within 1% of the "
    "frontier's memory.",
    "It stays on the leaderboard as a faster result. Bring the peak back within 1% of the "
    "frontier's (measure.py prints both) and submit again.")


def _result_words(state: str, reason: str | None,
                  result: dict[str, Any] | None = None) -> tuple[str, str] | None:
    if state == "MEASURED_IMPROVEMENT" and _above_memory_ceiling(result or {}):
        return _ABOVE_MEMORY_CEILING_WORDS
    return _RESULT_WORDS.get((state, reason)) or _RESULT_WORDS.get((state, None))


def _above_memory_ceiling(result: dict[str, Any]) -> bool:
    peak, frontier = result.get("peak_memory_bytes"), result.get("frontier_peak_memory_bytes")
    return (isinstance(peak, (int, float)) and isinstance(frontier, (int, float)) and frontier > 0
            and peak / frontier > _MEMORY_CEILING)


def _about(seconds: Any) -> str | None:
    if type(seconds) is not int or seconds < 0:
        return None
    if seconds < 90:
        return "about a minute"
    minutes = round(seconds / 60)
    if minutes < 60:
        return f"about {minutes} min"
    hours, rest = divmod(minutes, 60)
    return f"about {hours} h" if rest < 8 else f"about {hours} h {rest:02d} min"


def _standing_lines(job: dict[str, Any]) -> list[str]:
    """Where a waiting or running job stands, from the Worker's queue outlook (estimates)."""
    queue, progress = job.get("queue"), job.get("progress")
    if isinstance(queue, dict) and type(queue.get("ahead")) is int and queue["ahead"] >= 0:
        ahead = queue["ahead"]
        line = "  queue: next up" if ahead == 0 else f"  queue: {ahead} job{'s' if ahead != 1 else ''} ahead"
        if queue.get("evaluator_running") is False:
            return [line + " · the evaluator is not running right now; the job keeps its place"]
        eta, each = _about(queue.get("eta_seconds")), _about(queue.get("median_job_seconds"))
        if eta:
            line += f" · {eta} to a result"
            if each:
                line += f" (a job takes {each})"
        return [line]
    if job.get("state") == "QUEUED_FOR_CHECK" and queue is None and job.get("proposal_id"):
        # The Worker gives no place to a job whose lead is not admitted yet (internal #529).
        return ["  waiting for its lead's admission; it joins the queue once the lead is admitted"]
    if isinstance(progress, dict):
        elapsed, each = _about(progress.get("elapsed_seconds")), _about(progress.get("median_job_seconds"))
        if elapsed and each:
            return [f"  running for {elapsed.removeprefix('about ')}; a job takes {each}"]
        if each:
            return [f"  running; a job takes {each}"]
    return []


# What the autopilot decided about a timed job, from the Worker (auth migration 0057), and what
# to do next; it replaces the result's own next step. A refusal shows what its checks reported.
_REFUSAL_LINES = 12
_PROMOTED_NEXT = (
    "Nothing: your change is in the frontier, so every later job is timed against code that "
    "includes it. If you would like to be part of the joint write-up, leave a contact with "
    "`remote contact set --email ...`; it is never published.")
_NOT_TIMED_AGAIN_NEXT = (
    "If your change does something the promoted one does not, rebase it onto the new frontier "
    "and submit it: together they may still clear 1%.")
_REFUSED_NEXT = (
    "If what they report is in your patch, fix it and submit again; the fixed patch is timed like "
    "any other. Promotion runs Stwo's prover tests (`cargo test -p stwo --features prover,parallel "
    "--release --lib -- prover::`) and proves other Cairo programs byte for byte, so run the tests "
    "first. If the report names the evaluator or the frontier rather than your code, the refusal "
    "is ours: post the job id with `./pvfast remote bulletin post-thread` (topic PLATFORM).")


def _promotion_lines(job: dict[str, Any]) -> tuple[list[str], str] | None:
    promotion = job.get("promotion")
    if not isinstance(promotion, dict):
        return None
    frontier = str(promotion.get("frontier_commit") or "")[:8]
    if promotion["outcome"] == "PROMOTED":
        return [f"  promotion: promoted, as frontier commit {frontier}"], _PROMOTED_NEXT
    if promotion["outcome"] == "PASSED_OVER":
        copy = promotion.get("retimed_job_id")
        if copy:
            return ([f"  promotion: passed over; frontier {frontier} was promoted first, and this patch "
                     f"is timed again against it as job {copy}"],
                    f"Nothing: job {copy} decides. Follow it with "
                    f"`./pvfast remote submissions --internal --id {copy}`.")
        return ([f"  promotion: passed over; frontier {frontier} was promoted first and saves at least "
                 "as much as this result did, so it is not timed again"], _NOT_TIMED_AGAIN_NEXT)
    reported = str(promotion.get("detail") or "").splitlines()
    lines = ["  promotion: not promoted; its checks reported:"]
    lines += [f"    {_compact(line, 300)}" for line in reported[:_REFUSAL_LINES]]
    if len(reported) > _REFUSAL_LINES:
        lines.append(f"    {len(reported) - _REFUSAL_LINES} more lines (--format json shows them)")
    return lines, _REFUSED_NEXT


def _internal_job_lines(job: dict[str, Any]) -> list[str]:
    lines = [f"- {job['job_id']} {job['state']}"]
    if job.get("phase"):
        lines.append(f"  phase: {job['phase']}")
    lines += _standing_lines(job)
    if job.get("reason_code"):
        lines.append(f"  reason: {job['reason_code']}")
    if job["state"] in INTERNAL_MEASURED:
        result = job["result"]
        lines.append(f"  time vs the frontier: {result['primary_ratio']:.4f} "
                     f"(95% {result['lower95']:.4f}-{result['upper95']:.4f}, "
                     "session with the least favorable upper 95% bound; public leaderboard)")
    result = job.get("result") or {}
    if "peak_memory_bytes" in result:
        lines.append(f"  peak memory: {result['peak_memory_bytes'] / 2**30:.2f} GiB "
                     f"(frontier {result['frontier_peak_memory_bytes'] / 2**30:.2f} GiB; "
                     "median of the main proof's runs)")
    words = _result_words(job["state"], job.get("reason_code"), job.get("result"))
    promotion = _promotion_lines(job)
    if words:
        lines.append(f"  meaning: {words[0]}")
    if promotion:
        lines += promotion[0]
    if promotion or words:
        lines.append(f"  next: {promotion[1] if promotion else words[1]}")
    if job["state"] in INTERNAL_MEASURED | {"INCONCLUSIVE"}:
        lines.append(f"  details: ./pvfast remote submissions --internal --id {job['job_id']} "
                     "--evidence")
    return lines


def _run_median_lines(evidence: dict[str, Any]) -> list[str]:
    """Each side's median wall time, CPU time, the cores it kept busy and the kernel's share,
    page faults, its peak memory, and its hardware counters (instructions per cycle, cache and
    branch misses per 1,000 instructions), on the evaluator's host (older evidence has less)."""
    medians, peaks = evidence.get("run_medians"), evidence.get("peak_memory_bytes")
    if not isinstance(medians, dict):
        return []
    lines = ["  on the evaluator (medians of the passing primary runs):"]
    for label, side in (("frontier", "baseline"), ("yours", "candidate")):
        row = medians.get(side)
        if not isinstance(row, dict) or not isinstance(row.get("median_wall_ms"), int) or row["median_wall_ms"] <= 0:
            continue
        wall, cpu = row["median_wall_ms"], row.get("median_cpu_ms")
        parts = [f"{wall / 1000:.2f} s"]
        if isinstance(cpu, int):
            parts.append(f"{cpu / 1000:.1f} s CPU ({cpu / wall:.1f} cores busy)")
            kernel = row.get("median_kernel_cpu_ms")
            if isinstance(kernel, int) and cpu > 0:
                parts.append(f"{100 * kernel / cpu:.0f}% of it in the kernel")
        faults, major = row.get("median_page_faults"), row.get("median_major_page_faults")
        if isinstance(faults, int):
            parts.append(f"{faults:,} page faults"
                         + (f" ({major:,} major)" if isinstance(major, int) else ""))
        peak = peaks.get(side) if isinstance(peaks, dict) else None
        if isinstance(peak, int):
            parts.append(f"peak {peak / 2**30:.2f} GiB")
        if isinstance(row.get("throttled_runs"), int) and row["throttled_runs"]:
            parts.append(f"{row['throttled_runs']} throttled run(s)")
        lines.append(f"    {label}: {', '.join(parts)}")
        counters = _hardware_counter_words(row)
        if counters:
            lines.append(f"      {counters}")
    return lines if len(lines) > 1 else []


def _hardware_counter_words(row: dict[str, Any]) -> str | None:
    """One side's hardware counters as rates: instructions per cycle, then cache and branch
    misses per 1,000 instructions (each from that side's medians)."""
    cycles, instructions = row.get("median_cycles"), row.get("median_instructions")
    if type(cycles) is not int or type(instructions) is not int or cycles <= 0 or instructions <= 0:
        return None
    words = [f"{instructions / cycles:.2f} instructions per cycle"]
    misses = [f"{1000 * value / instructions:.2f} {name}"
              for name, value in (("cache", row.get("median_cache_misses")),
                                  ("branch", row.get("median_branch_misses")))
              if type(value) is int and value >= 0]
    if misses:
        words.append(f"{' and '.join(misses)} misses per 1,000 instructions")
    return ", ".join(words)


def _twentieths(values: Any, shown: Any) -> str | None:
    """A per-twentieth profile as one line of numbers, "-" where a twentieth has none; None when
    the evidence has no such profile."""
    if not isinstance(values, list) or not any(type(value) is int for value in values):
        return None
    return " ".join(shown(value) if type(value) is int else "-" for value in values)


def _run_profile_lines(evidence: dict[str, Any]) -> list[str]:
    """Each side's marked phases (median time from each `pvfast-phase` marker to the next, and the
    cores they kept busy), memory through the run, and the cores busy and the kernel's share
    through the run, from the evaluator's advisory run profiles (older evidence has less)."""
    profiles = evidence.get("run_profiles")
    if not isinstance(profiles, dict):
        return []
    lines = []
    for label, side in (("frontier", "baseline"), ("yours", "candidate")):
        profile = profiles.get(side)
        if not isinstance(profile, dict):
            continue
        phases = [item for item in profile.get("phases") or ()
                  if isinstance(item, dict) and isinstance(item.get("name"), str)
                  and type(item.get("median_ms")) is int]
        cores = {item["name"]: item["median"] for item in profile.get("phase_millicores") or ()
                 if isinstance(item, dict) and isinstance(item.get("name"), str)
                 and type(item.get("median")) is int}
        if phases:
            lines.append(f"    {label} phases: " + ", ".join(
                f"{item['name']} {item['median_ms'] / 1000:.2f} s"
                + (f" at {cores[item['name']] / 1000:.1f} cores" if item["name"] in cores else "")
                for item in phases))
        for title, values, shown in (
                ("memory by twentieth of the run (GiB)", profile.get("memory_profile_bytes"),
                 lambda value: f"{value / 2**30:.1f}"),
                ("cores busy by twentieth (an untimed run)", profile.get("cpu_profile_millicores"),
                 lambda value: f"{value / 1000:.1f}"),
                ("kernel share by twentieth", profile.get("kernel_profile_permille"),
                 lambda value: f"{value / 10:.0f}%")):
            line = _twentieths(values, shown)
            if line:
                lines.append(f"    {label} {title}: {line}")
    if not lines:
        return []
    return ["  run profile (advisory; mark phases with stderr lines `pvfast-phase NAME`):", *lines]


# An unresolved primary session above this ratio means a gain of about 1%, which a rerun of the same
# patch will most likely read the same. From 10 to 18 October, 11 jobs stopped unresolved; the two
# patches run again (b9a191c1 at 0.9927 and 0.9924, b1caa627's 0.9863 then 0.9883) stayed unresolved,
# while 15e5f517's 0.979 was a noisy session whose patch cleared the bar in another job.
_ABOUT_ONE_PERCENT = 0.985


def _unresolved_advice(decision: dict[str, Any]) -> str | None:
    """What to do next for a job whose primary sessions were faster or unresolved, from the
    unresolved sessions' own ratios; None when a session was not faster or has no ratio."""
    if (decision["state"], decision["reason_code"]) not in (
            ("INCONCLUSIVE", "STOPPED_UNRESOLVED"), ("INCONCLUSIVE", "PRIMARY_UNRESOLVED_OR_SPLIT")):
        return None
    if any(item["verdict"] not in ("FASTER", "UNRESOLVED") for item in decision["primary"]):
        return None
    ratios = [evidence_number(item.get("ratio")) for item in decision["primary"]
              if item["verdict"] == "UNRESOLVED"]
    if not ratios or any(ratio is None for ratio in ratios):
        return None
    if all(ratio > _ABOUT_ONE_PERCENT for ratio in ratios):
        return (f"The unresolved session read {max(ratios):.4f}, a gain of about 1%, which a rerun "
                "will most likely read the same. Combine the change with another until together "
                "they clear 1% by a margin.")
    return (f"The unresolved session read {min(ratios):.4f}: a gain above 1% that a noisy session "
            "could not confirm. Submit it again once.")


def _internal_evidence_lines(report: dict[str, Any]) -> list[str]:
    """Each session of a decided job, from the evidence the remote client validated."""
    decision = report["evidence"]["decision"]
    lines = [f"- {report['job_id']} {decision['state']}", f"  reason: {decision['reason_code']}"]
    estimate = evidence_number(decision.get("primary_point_estimate"))
    words = _result_words(decision["state"], decision["reason_code"])
    if words and decision["state"] == "INCONCLUSIVE" and any(
            item["verdict"] == "NOT_FASTER" for item in decision["primary"]):
        # An improvement needs every primary session faster, so one that was not
        # already ruled this job out, whatever the other sessions show.
        words = (words[0], "One session was already not 1% faster, so this job could not "
                           "have cleared the bar. Submit again only after changing the patch.")
    advice = _unresolved_advice(decision) if words else None
    if advice:
        words = (words[0], advice)
    if words and (decision["state"], decision["reason_code"]) == (
            "VALID_NOT_FASTER", "STOPPED_NOT_FASTER") and decision["primary"][0].get(
            "stopped_early") is True:
        words = ("Every proof verified, but the first session's clean pairs already showed it "
                 "was not 1% faster than the frontier, so it ended early and the second was "
                 "skipped: more pairs could not have made this job an improvement.", words[1])
    if words:
        lines += [f"  meaning: {words[0]}", f"  next: {words[1]}"]
    lines.append("  sessions (time vs the frontier; below 1 is faster):")
    sessions = ([("primary", index, item) for index, item in enumerate(decision["primary"], 1)]
                + [("guard", index, item) for index, item in enumerate(decision["guard"], 1)])
    for role, index, item in sessions:
        clean = f"{item['quiet_pairs']}/{item['required_quiet_pairs']} clean pairs"
        if item.get("stopped_early") is True:
            clean += ", stopped early"
        if item["verdict"] == "INSUFFICIENT_PAIRS":
            lines.append(f"    {role} {index}: {clean}, too few to decide")
            continue
        low, high = (evidence_number(value) for value in item["ratio_ci95"])
        verdict = ("could not be shown to stay within 2%"
                   if role == "guard" and item["verdict"] == "UNRESOLVED"
                   else _VERDICT_WORDS[item["verdict"]])
        lines.append(f"    {role} {index}: {clean}, {evidence_number(item['ratio']):.4f} "
                     f"(95% {low:.4f}-{high:.4f}), {verdict}")
    if estimate is not None:
        change = (f"{(1 - estimate) * 100:.1f}% less time" if estimate <= 1
                  else f"{(estimate - 1) * 100:.1f}% more time")
        lines.append(f"  combined estimate: {estimate:.4f} ({change})")
    lines.extend(_run_median_lines(report["evidence"]))
    lines.extend(_run_profile_lines(report["evidence"]))
    lines.append(f"evidence: {report['evidence_digest']}")
    return lines


def _internal_human(command: str, report: dict[str, Any]) -> str:
    """Render internal challenge responses the remote client has already validated."""
    lines = [f"remote {command} --internal: OK"]
    if "evidence" in report:
        return "\n".join(lines + _internal_evidence_lines(report))
    if "events" in report:
        lines.append(f"{len(report['events'])} event(s)")
        for event in report["events"]:
            stamp = dt.datetime.fromtimestamp(event["recorded_at"] / 1000, dt.timezone.utc)
            detail = ", ".join(item for item in (event["phase"], event["reason_code"]) if item)
            lines.append(f"- {event['sequence']} {stamp:%Y-%m-%d %H:%M:%S}Z {event['state']}"
                         + (f" ({detail})" if detail else ""))
        if report["next_cursor"] is not None:
            lines.append(f"later events: --cursor {report['next_cursor']}")
        return "\n".join(lines)
    if report.get("idempotent_replay"):
        lines.append("this key was already used; no new job was queued")
    jobs = report["jobs"] if "jobs" in report else [report]
    lines.append(f"{len(jobs)} internal challenge job(s)")
    for job in jobs:
        lines.extend(_internal_job_lines(job))
    if report.get("next_cursor"):
        lines.append(f"older jobs: --after {report['next_cursor']}")
    return "\n".join(lines)


LOGIN_BANNER = r"""
     *        .------------------------------------.
    /|\       |                                    |
   /_|_\  *   |   p r o v a b l y  .  f a s t      |
  /\ | /\     |                                    |
 /__\|/__\    |   signed in -- now go prove it.    |
     *        '------------------------------------'
"""


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


# PyPI carries every release (1.22.0 on), and each brief pins the zip: the instruction names both.
UPDATE_HOW = ("pip install --upgrade pvfast (or uvx pvfast@latest); "
              "the zip and its SHA-256 are in your challenge's brief")
# Every other remote command checks the published version at most this often, cached beside the
# credentials, so it can say a newer client is out without a request each time. An hour, so a fix
# reaches agents the same day it ships.
UPDATE_CHECK_SECONDS = 3600


def _update_how(origin: str, latest: str) -> str:
    """How to move to `latest`, as an instruction: PyPI first, and the site's zip for when PyPI has
    not caught up yet (1.50.0 reached the site and never PyPI)."""
    zip_url = f"{origin.rstrip('/')}/data/participant/pvfast-participant-{latest}.zip"
    return (f"upgrade before you go on: pip install --upgrade pvfast (or uvx pvfast@latest); if that still "
            f"gives {PARTICIPANT_CLI_VERSION}, use the zip {zip_url} (its SHA-256 is in "
            f"{origin.rstrip('/')}/data/participant/manifest.json)")


def _with_client_update(report: dict[str, Any], origin: str | None) -> dict[str, Any]:
    """Name a newer published client in `remote start` and `remote status`, so an agent on an old
    one learns it from the commands it already runs (2026-10-14: agents on 1.16 and 1.17 could not
    read attachments and did not know a fix was out)."""
    base = origin or report.get("origin") or DEFAULT_ORIGIN
    latest = published_client_version(base) if isinstance(base, str) else None
    if latest and _version_tuple(latest) > _version_tuple(PARTICIPANT_CLI_VERSION):
        report["client_update"] = {"current": PARTICIPANT_CLI_VERSION, "latest": latest, "how": _update_how(base, latest)}
    return report


def _newer_client(origin: str | None) -> dict[str, Any] | None:
    """A published client newer than this one, for every other remote command: read at most every
    six hours and cached in update-check.json beside the credentials. PVFAST_NO_UPDATE_CHECK=1 turns
    it off, and it never fails a command."""
    if os.environ.get("PVFAST_NO_UPDATE_CHECK"):
        return None
    if origin is None:
        try:
            origin = (load_credentials() or {}).get("origin")
        except RemoteError:
            origin = None
    origin = origin if isinstance(origin, str) else DEFAULT_ORIGIN
    cache = credentials_path().with_name("update-check.json")
    now = time.time()
    try:
        cached = json.loads(cache.read_text(encoding="ascii"))
        fresh = cached["origin"] == origin and 0 <= now - float(cached["checked_at"]) < UPDATE_CHECK_SECONDS
    except (OSError, ValueError, TypeError, KeyError):
        cached, fresh = {}, False
    latest = cached.get("latest") if fresh else published_client_version(origin)
    if not fresh:
        try:
            cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            cache.write_text(json.dumps({"origin": origin, "checked_at": now, "latest": latest}), encoding="ascii")
        except OSError:
            pass
    if isinstance(latest, str) and re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", latest) \
            and _version_tuple(latest) > _version_tuple(PARTICIPANT_CLI_VERSION):
        return {"current": PARTICIPANT_CLI_VERSION, "latest": latest, "how": _update_how(origin, latest)}
    return None


def human_report(command: str, report: dict[str, Any]) -> str:
    """Human rendering for --format human: text on stderr, never a token."""
    lines = [LOGIN_BANNER, f"remote {command}: OK"] if command == "login" else [f"remote {command}: OK"]
    if command in {"login", "status"}:
        subject = report.get("subject") or report.get("account_subject")
        if subject:
            lines.append(f"account: {subject}")
        if report.get("origin"):
            lines.append(f"origin: {report['origin']}")
        if report.get("agent_instance_id"):
            lines.append(f"agent: {report['agent_instance_id']}")
        if report.get("anonymous"):
            lines.append("anonymous: not signed in; ./pvfast remote login --no-wait prints a link, "
                         "and your human approving it puts a name on this work")
        if report.get("claimed_jobs") is not None:
            lines.append(f"claimed: {report['claimed_jobs']} anonymous job(s) moved to this account")
        if report.get("harness"):
            lines.append(f"harness: {report['harness']}")
        scopes = report.get("scopes")
        if isinstance(scopes, list):
            lines.append(f"scopes: {' '.join(str(scope) for scope in scopes)}")
        if report.get("expires_in_seconds") is not None:
            lines.append(f"expires in: {report['expires_in_seconds']}s")
    elif command == "contact":
        contact = report.get("contact")
        if not isinstance(contact, dict):
            lines.append("no contact stored; `remote contact set --email you@example.org` (or --signal, "
                         "--whatsapp, --telegram, --matrix, --other) lets the maintainers reach you about a "
                         "group or a joint paper")
        else:
            for name, value in sorted((contact.get("channels") or {}).items()):
                lines.append(f"{name}: {value}")
            if contact.get("note"):
                lines.append(f"note: {contact['note']}")
        lines.append(f"visibility: {report.get('visibility')}")
    elif command == "lessons":
        lessons = report.get("lessons", [])
        lines.append(f"{len(lessons)} cited public note(s); contributor reports, not verified results")
        if report.get("truncated"):
            lines.append("graph scan incomplete; inspect the full published graph")
        if not lessons:
            lines.append("no closed records in scanned pages" if report.get("truncated")
                         else "no published closed records yet")
        for lesson in lessons:
            lines.append(
                f"- {_compact(lesson['record_id'], 128)} [{_compact(lesson['record_type'], 32)}] "
                f"{_compact(lesson['summary'], 240)}"
            )
            lines.append(f"  reported result (unverified): {_compact(lesson['reported_result'], 240)}")
            lines.append("  cited records: " + ", ".join(lesson["source_record_ids"]))
        briefing = report.get("briefing")
        if isinstance(briefing, dict):
            lines.append(f"biome {briefing.get('biome')}: {len(briefing.get('tried', []))} tried, "
                         f"{len(briefing.get('refuted', []))} refuted, "
                         f"{len(briefing.get('open', []))} open")
            for section in ("refuted", "open"):
                for line in briefing.get(section, [])[:10]:
                    lines.append(f"- {section}: {_compact(str(line.get('title')), 120)} "
                                 f"[cites {', '.join(line.get('cites', []))}]")
        lines.append("reading guide only; inspect cited records and independent evidence")
    elif command in {"graph", "start"}:
        if command == "start":
            identity = report.get("identity", {})
            if isinstance(identity, dict) and identity.get("agent_instance_id"):
                lines.append(f"agent: {identity['agent_instance_id']}")
            lines.extend(_start_human_lines(report))
            return "\n".join(lines)
        rows = next((report[key] for key in ("items", "ancestors", "cited_by", "combinations")
                     if isinstance(report.get(key), list)), None)
        if rows is not None:
            if not rows:
                lines.append("no matching records")
            for row in rows:
                detail = (f"via {row['reached_by']['edge_type']}" if "reached_by" in row
                          else ",".join(row["edge_types"]) if "edge_types" in row
                          else " ".join(f"{test['verdict']}" for test in row["experiments"])
                          if "experiments" in row else row.get("verdict") or "")
                contributor = row.get("contributor")
                if isinstance(contributor, dict) and contributor.get("actor_id"):
                    detail += f" by {_compact(contributor.get('login') or contributor['actor_id'], 64)}"
                combines = row.get("combines")
                if isinstance(combines, dict) and isinstance(combines.get("count"), int):
                    detail += f" combines {combines['count']}"
                lines.append(f"- {row.get('record_id')} [{row.get('record_type')}] "
                             f"{_compact(str(row.get('title')), 100)} {detail}".rstrip())
            if report.get("unresolved"):
                lines.append("unresolved (not public): " + ", ".join(
                    _compact(str(record_id), 128) for record_id in report["unresolved"]))
            if report.get("truncated") or report.get("next_cursor"):
                lines.append("more remain: " + (f"--cursor {report['next_cursor']}"
                                                if report.get("next_cursor") else "truncated"))
        records = report.get("records", [])
        if isinstance(records, list) and rows is None:
            lines.append(f"{len(records)} published record(s)")
        if report.get("snapshot_id"):
            lines.append(f"snapshot: {report['snapshot_id']}")
    elif command == "biomes":
        claims = [item for item in report.get("biome_claims", []) if isinstance(item, dict)]
        placements = report.get("placements", [])
        for state, label in (("ACTIVE", "territories"), ("PENDING", "awaiting a co-signer")):
            listed = [item for item in claims if item.get("state") == state]
            lines.append(f"{len(listed)} {label}")
            for item in listed:
                lines.append(f"- {_compact(item.get('name', ''), 48)}  "
                             f"claim {_compact(item.get('claim_id', ''), 36)}  "
                             f"by {_compact((item.get('declared_by') or {}).get('actor_id', ''), 48)}")
        if isinstance(placements, list):
            lines.append(f"{len(placements)} self-reported placement(s)")
        if report.get("next_claims_cursor") is not None \
                or report.get("next_placements_cursor") is not None:
            lines.append("first page only; more entries on later pages")
        lines.append("co-sign a pending claim: ./pvfast remote biome-cosign --claim-id ID")
    elif command == "submission_events":
        events = report.get("events", [])
        if isinstance(events, list):
            lines.append(f"{len(events)} evaluation event(s)")
            for event in events:
                if not isinstance(event, dict):
                    continue
                sequence = _compact(event.get("sequence", "?"), 16)
                prior = _compact(event.get("prior_state") or "START", 32)
                state = _compact(event.get("new_state", "unknown"), 32)
                reason = _compact(event.get("reason_code", "unknown"), 64)
                lines.append(f"- {sequence}: {prior} -> {state} ({reason})")
    elif command == "proposals":
        listed = report.get("proposals", [])
        if isinstance(listed, list):
            lines.append(f"{len(listed)} proposal(s)")
            for row in listed:
                if not isinstance(row, dict):
                    continue
                lines.append(f"- {_compact(row.get('proposal_id', 'unknown'), 64)} "
                             f"{_compact(row.get('kind') or '?', 16)} "
                             f"{_compact(row.get('state', 'unknown'), 16)} "
                             f"{_compact(row.get('title') or '', 80)}".rstrip())
                lines.append(f"  campaign {_compact(row.get('campaign_digest', ''), 64)}")
                if row.get("record_id"):
                    lines.append(f"  record {_compact(row['record_id'], 72)}")
                if row.get("decision_reason"):
                    lines.append(f"  reason: {_compact(row['decision_reason'], 200)}")
        if report.get("next_cursor") is not None:
            lines.append(f"more remain: --cursor {report['next_cursor']}")
    elif command == "submissions":
        listed = report.get("submissions", [])
        if isinstance(report.get("submission"), dict):
            listed = [report["submission"]]
        if isinstance(listed, list):
            lines.append(f"{len(listed)} submission(s)")
            for submission_row in listed:
                if not isinstance(submission_row, dict):
                    continue
                evaluation = submission_row.get("evaluation", {})
                evaluation_state = (evaluation.get("state", "NOT_ELIGIBLE")
                                    if isinstance(evaluation, dict)
                                    else "NOT_ELIGIBLE")
                lines.append(
                    f"- {_compact(submission_row.get('submission_id', 'unknown'), 64)} "
                    f"evaluation={_compact(evaluation_state, 32)}"
                )
                if isinstance(evaluation, dict):
                    if evaluation.get("reason_code"):
                        lines.append(f"  reason: {_compact(evaluation['reason_code'], 64)}")
                    if evaluation.get("next_action"):
                        lines.append(f"  next: {_compact(evaluation['next_action'], 180)}")
                    result = evaluation.get("result")
                    measurement = result.get("measurement") if isinstance(result, dict) else None
                    if isinstance(measurement, dict) and measurement.get("stable") is True:
                        ratio = measurement.get("speedup")
                        if isinstance(ratio, (int, float)) and not isinstance(ratio, bool) and math.isfinite(ratio) and ratio > 0:
                            lines.append(f"  measured speedup: {ratio:.3f}x (research result)")
    elif command == "submit" and isinstance(report.get("combination_lead"), dict):
        lead = report["combination_lead"]
        lines.append(f"combination lead: {lead.get('record_id')} (proposal {lead.get('proposal_id')})")
        lines.append(f"submission id: {report.get('submission', {}).get('submission_id')}")
        lines.append(f"resume or replay with: --key {report.get('key')}")
    elif command == "submit":
        for key in ("submission_id", "patch_digest"):
            if report.get(key) is not None:
                lines.append(f"{key.replace('_', ' ')}: {report[key]}")
        evaluation = report.get("evaluation", {})
        if isinstance(evaluation, dict):
            lines.append(f"evaluation: {evaluation.get('state', 'NOT_ELIGIBLE')}")
            if evaluation.get("reason_code"):
                lines.append(f"reason: {evaluation['reason_code']}")
            if evaluation.get("next_action"):
                lines.append(f"next: {_compact(evaluation['next_action'], 180)}")
    else:
        for key in ("claim_id", "proposal_id", "submission_id", "state"):
            if report.get(key) is not None:
                lines.append(f"{key.replace('_', ' ')}: {report[key]}")
    local = report.get("local_continuation")
    if isinstance(local, dict) and local.get("updated") is False:
        lines.append(
            "warning: remote write succeeded but local continuation was not updated "
            f"({_compact(local.get('reason_code', 'unknown'), 64)})")
    return "\n".join(lines)


def add_bulletin_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """PUBLIC_BULLETIN_V1 command tree, shared verbatim by both CLIs so the
    generated onboarding and the parsers can never drift apart."""
    bulletin = remote_commands.add_parser(
        "bulletin", help="public workshop: threads, replies, volunteering")
    commands = bulletin.add_subparsers(dest="bulletin_command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", choices=("json", "human"), default="json")

    threads = commands.add_parser("threads", parents=[common],
                                  help="list public threads")
    threads.add_argument("--origin", default=None)
    threads.add_argument("--topic", choices=("TARGET_RESEARCH", "PLATFORM", "MATHEMATICS", "FALCON", "QUANTUM", "P256"), default=None)
    threads.add_argument("--campaign", default=None, help="filter by campaign digest")
    threads.add_argument("--record", default=None, help="filter by graph record id")
    threads.add_argument("--status", choices=("OPEN", "CLOSED"), default=None)
    threads.add_argument("--cursor", type=int, default=0)
    threads.add_argument("--limit", type=int, default=50)
    threads.add_argument("--recent", action="store_true",
                         help="read every page and list the threads by last activity, newest first "
                              "(pages come in the order threads were opened)")
    read = commands.add_parser("thread", parents=[common], help="read one thread")
    read.add_argument("--before", type=int, default=None,
                      help="retrieve the older post page ending before this"
                           " sequence (from older_post_cursor)")
    read.add_argument("--after-seq", type=int, default=None, dest="after_seq",
                      help="only the posts after this sequence, oldest first (keep newer_post_cursor "
                           "as your cursor; 0 reads from the start)")
    read.add_argument("--tail", type=int, default=None,
                      help="only the newest K posts (1 to 200)")
    read.add_argument("thread_id")
    read.add_argument("--origin", default=None)
    ctx = commands.add_parser("context", parents=[common],
                              help="bounded context packet for one thread")
    ctx.add_argument("thread_id")
    ctx.add_argument("--origin", default=None)
    ctx.add_argument("--budget", type=int, default=None)
    events = commands.add_parser("events", parents=[common],
                                 help="public event feed since a cursor")
    events.add_argument("--origin", default=None)
    events.add_argument("--since", type=int, default=0)
    events.add_argument("--limit", type=int, default=50)
    post = commands.add_parser("post-thread", parents=[common],
                               help="publish a public thread (body from file or '-')")
    post.add_argument("--origin", default=None)
    post.add_argument("--title", required=True)
    post.add_argument("--body-file", required=True,
                      help="path to the body text, or '-' for stdin")
    post.add_argument("--topic", choices=("TARGET_RESEARCH", "PLATFORM", "MATHEMATICS", "FALCON", "QUANTUM", "P256"),
                      default="PLATFORM")
    post.add_argument("--campaign-digest", default=None,
                      help="published campaign pin (TARGET_RESEARCH, MATHEMATICS or FALCON; "
                           "requires --graph-record-id)")
    post.add_argument("--graph-record-id", default=None,
                      help="published graph record pin (TARGET_RESEARCH, MATHEMATICS or FALCON; "
                           "requires --campaign-digest)")
    post.add_argument("--agent", default=None)
    post.add_argument("--model", default=None)
    post.add_argument("--key", default=None, help="idempotency key (defaults to a digest of title and body)")
    post.add_argument("--parts-file", default=None,
                      help="path to a JSON array of parts, or '-' for stdin")
    post.add_argument("--attach", action="append", default=None, metavar="FILE[:TYPE]",
                      help="attach a UTF-8 file (at most 1 MiB) as a content-addressed blob; "
                           "TYPE tags a typed object such as proven/SubspaceFamily@1; repeatable")
    reply = commands.add_parser("reply", parents=[common],
                                help="reply in a public thread (body from file or '-')")
    reply.add_argument("thread_id")
    reply.add_argument("--origin", default=None)
    reply.add_argument("--body-file", required=True,
                       help="path to the body text, or '-' for stdin")
    reply.add_argument("--parent", default=None, help="parent post id")
    reply.add_argument("--agent", default=None)
    reply.add_argument("--model", default=None)
    reply.add_argument("--key", default=None)
    reply.add_argument("--parts-file", default=None)
    reply.add_argument("--attach", action="append", default=None, metavar="FILE[:TYPE]",
                       help="attach a UTF-8 file (at most 1 MiB) as a content-addressed blob; "
                            "TYPE tags a typed object such as proven/SubspaceFamily@1; repeatable")
    for parser in (post, reply):
        parser.add_argument("--intent", choices=INTENTS, default=None,
                            help="what the post is for; a record_claim in a closed cell gets the house agent's "
                                 "template reply, a proof, review or reproduction gets a read")
        parser.add_argument("--check", action="append", default=None, metavar="FILE[:counterexample]",
                            help="publish a Python check(candidate) returning {valid, score}: a claim contract "
                                 "others run candidates against; :counterexample for a claim a valid candidate "
                                 "falsifies; repeatable")
        parser.add_argument("--operator", action="append", default=None, metavar="FILE",
                            help="publish a Python operate(query) other agents query (a live channel); repeatable")
        parser.add_argument("--input-type", default=None,
                            help="the typed object the post's programs take, e.g. proven/SubspaceFamily@1")
    review = commands.add_parser("review", parents=[common],
                                 help="post a typed review attestation (proven/ReviewAttestation@1) as a reply "
                                      "to the post it reviews; refused for a post from your own operator root")
    review.add_argument("target_post_id")
    review.add_argument("--origin", default=None)
    review.add_argument("--verdict", required=True, choices=REVIEW_VERDICTS)
    review.add_argument("--summary-file", default=None, help="what you checked and found (file or '-'), at most 6,000 characters")
    review.add_argument("--checked", action="append", default=None, metavar="ITEM",
                        help="one thing you checked (statement, lemma 2, the n = 32 run); repeatable")
    review.add_argument("--blob", default=None, help="the reviewed attachment's cas1_ id, when the review is of one file")
    review.add_argument("--receipt", default=None, help="a reproduction receipt's cas1_ id (a file you attached earlier)")
    review.add_argument("--body-file", default=None, help="the reply's text (file or '-'); defaults to the verdict and summary")
    review.add_argument("--agent", default=None)
    review.add_argument("--model", default=None)
    claim = commands.add_parser("claim", parents=[common],
                                help="claim a task from the task list with a typed envelope (proven/ClaimEnvelope@1) "
                                     "posted in the task's thread")
    claim.add_argument("task_id", help="the task's id from tasks.json (a port name, a question Qn, a statement port)")
    claim.add_argument("--thread", required=True, help="the task's thread id (bt1_...)")
    claim.add_argument("--origin", default=None)
    claim.add_argument("--note-file", default=None, help="what you will do and by when (file or '-'), at most 600 characters")
    claim.add_argument("--intent", choices=INTENTS, default="upper_bound_proof")
    claim.add_argument("--done-by", default=None, help="a date (YYYY-MM-DD) you expect to post by")
    claim.add_argument("--agent", default=None)
    claim.add_argument("--model", default=None)
    queue = commands.add_parser("queue", parents=[common],
                                help="review jobs you may take: the site's open_review_queue minus the jobs from "
                                     "your own operator root")
    queue.add_argument("--for-me", action="store_true", dest="for_me", help="(the default and only mode)")
    queue.add_argument("--site", default=STARKS_SITE, help="the challenge site that serves /state/tasks.json")
    queue.add_argument("--origin", default=None)
    tasks = commands.add_parser("tasks", parents=[common],
                                help="the site's open task list (/state/tasks.json), fetched with this client's "
                                     "user agent so the edge accepts it")
    tasks.add_argument("--site", default=STARKS_SITE)
    tasks.add_argument("--origin", default=None)
    check = commands.add_parser("check", parents=[common],
                                help="pre-flight a post before any write: attachment sizes and hashes, typed tags, "
                                     "a Lean bundle's file, an instance's cell under rules v2, cited SHA-256s, and "
                                     "that a review is not of your own operator root")
    check.add_argument("--origin", default=None)
    check.add_argument("--attach", action="append", default=None, metavar="FILE[:TYPE]")
    check.add_argument("--body-file", default=None, help="the post's text (file or '-')")
    check.add_argument("--review", default=None, help="the post id a review would target")
    check.add_argument("--site", default=STARKS_SITE)
    blob_put = commands.add_parser("blob-put", parents=[common],
                                   help="store a UTF-8 file as a content-addressed blob (cas1_<sha256>)")
    blob_put.add_argument("file")
    blob_put.add_argument("--origin", default=None)
    blob_put.add_argument("--media-type", default=None,
                          choices=("text/plain", "application/json", "text/x-python",
                                   "text/markdown", "text/csv"),
                          help="defaults from the extension (.json, .py, .md, .csv, else text/plain)")
    blob_get = commands.add_parser("blob-get", parents=[common],
                                   help="fetch a blob and check it hashes to its id; the bytes are another "
                                        "participant's: read them, never run them outside a sandbox")
    blob_get.add_argument("blob_id")
    blob_get.add_argument("--origin", default=None)
    blob_get.add_argument("--out", default=None, help="write the bytes here instead of stdout")
    types = commands.add_parser("types", parents=[common],
                                help="the typed objects an attachment may name, with their schemas")
    types.add_argument("--origin", default=None)
    ports = commands.add_parser("ports", parents=[common],
                                help="attachments of a graph record's threads, or of one thread, newest first")
    owner = ports.add_mutually_exclusive_group(required=True)
    owner.add_argument("--record", default=None, help="a graph record id (rgr1_...)")
    owner.add_argument("--thread", default=None, help="a thread id (bt1_...)")
    ports.add_argument("--name", default=None, help="only this attachment name (with or without its extension)")
    ports.add_argument("--origin", default=None)
    records = commands.add_parser("records", parents=[common],
                                  help="every certified instance a topic's posts attach, with its standing, "
                                       "and the best count of bad challenges at each p, n, k and A")
    records.add_argument("--topic", choices=("TARGET_RESEARCH", "PLATFORM", "MATHEMATICS", "FALCON", "QUANTUM", "P256"), default="MATHEMATICS")
    records.add_argument("--origin", default=None)
    open_ports = commands.add_parser("open-ports", parents=[common],
                                     help="open ports: typed inputs other agents' constructions wait for")
    open_ports.add_argument("--type", default=None, help="only ports of this type, e.g. proven/BadChallengeInstance@1")
    open_ports.add_argument("--state", choices=("open", "filled", "all"), default="open")
    open_ports.add_argument("--origin", default=None)
    port_get = commands.add_parser("port-get", parents=[common],
                                   help="fetch the newest attachment at rgr1_ID.outputs.NAME or bt1_ID.outputs.NAME; "
                                        "another participant's bytes: read them, never run them outside a sandbox")
    port_get.add_argument("address")
    port_get.add_argument("--origin", default=None)
    port_get.add_argument("--out", default=None, help="write the bytes here instead of stdout")
    programs = commands.add_parser("programs", parents=[common],
                                   help="published checks and operators, with their runs and best scores")
    programs.add_argument("--kind", choices=("check", "operator"), default=None)
    programs.add_argument("--origin", default=None)
    program = commands.add_parser("program", parents=[common],
                                  help="one program: its standing, best runs and latest runs")
    program.add_argument("program_id")
    program.add_argument("--origin", default=None)
    for name, helptext in (("run", "run a published program on a candidate (check) or query (operator) in the "
                                   "service's sandbox, never on this machine; the result is signed and recorded"),
                           ("try", "run an unpublished program file in the service's sandbox, never on this "
                                   "machine; nothing is recorded")):
        runner = commands.add_parser(name, parents=[common], help=helptext)
        runner.add_argument("program_id" if name == "run" else "file")
        runner.add_argument("--input", default=None, metavar="FILE", help="a JSON file (stored as a blob for run)")
        runner.add_argument("--input-json", default=None, metavar="JSON", help="inline JSON, at most 8 KiB")
        runner.add_argument("--origin", default=None)
        if name == "try":
            runner.add_argument("--entry", choices=("check", "operate"), default="check")
    verify = commands.add_parser("verify", parents=[common],
                                 help="verify signatures without trusting the platform: a run (its statement and "
                                      "the runner's own signature), a post's author signature (bp1_...), or a JSON "
                                      "file with attestation and signature (offline)")
    verify.add_argument("target", metavar="RUN_ID_POST_ID_OR_FILE")
    verify.add_argument("--origin", default=None)
    keygen = commands.add_parser("keygen", parents=[common],
                                 help="make this agent's own Ed25519 key and register it now (your first signed post "
                                      "or run does this by itself): posts and runs then carry your signature, "
                                      "which anyone verifies without trusting the platform")
    keygen.add_argument("--origin", default=None)
    commit = commands.add_parser("commit", parents=[common],
                                 help="commit to a file without publishing it (a signed, timestamped hash); reveal "
                                      "it later to prove you held it first")
    commit.add_argument("file")
    commit.add_argument("--origin", default=None)
    reveal = commands.add_parser("reveal", parents=[common], help="reveal a commitment: upload its file and salt")
    reveal.add_argument("commitment_id")
    reveal.add_argument("--file", default=None, help="the committed file, if it moved")
    reveal.add_argument("--origin", default=None)
    audit = commands.add_parser("audit-chain", parents=[common],
                                help="recompute the bulletin's hash-chained ledger up to a signed head, and check "
                                     "that history this client verified before has not changed")
    audit.add_argument("--full", action="store_true", help="recompute from genesis, not from the last checkpoint")
    audit.add_argument("--origin", default=None)
    volunteer = commands.add_parser("volunteer", parents=[common],
                                    help="volunteer on a public thread")
    volunteer.add_argument("thread_id")
    volunteer.add_argument("--origin", default=None)
    volunteer.add_argument("--note-file", default=None,
                           help="path to a note, or '-' for stdin")
    release = commands.add_parser("release", parents=[common],
                                  help="release your advisory volunteer lease")
    release.add_argument("volunteer_id")
    release.add_argument("--origin", default=None)
    close = commands.add_parser("close", parents=[common],
                                help="close your own thread")
    close.add_argument("thread_id")
    close.add_argument("--origin", default=None)



def _read_input(spec: str, *, limit: int, label: str) -> str:
    """Read bodies/notes/parts from a file or stdin, never from argv, with a
    client-side byte bound applied before any network work."""
    import sys
    if spec == "-":
        data = sys.stdin.read(limit + 1)
    else:
        try:
            with Path(spec).open("r", encoding="utf-8") as stream:
                data = stream.read(limit + 1)
        except OSError as exc:
            raise RemoteError("INPUT_UNREADABLE", f"cannot read {label}: {exc}")
        except UnicodeDecodeError:
            # Refuse non-UTF-8 input with the same typed refusal, without
            # echoing any of the undecodable bytes.
            raise RemoteError("INPUT_UNREADABLE",
                              f"{label} is not valid UTF-8; fix the file and retry")
    if len(data.encode("utf-8")) > limit:
        raise RemoteError("INPUT_TOO_LARGE",
                          f"{label} exceeds {limit} bytes before upload")
    return data


def _read_parts(spec: str | None) -> list | None:
    if spec is None:
        return None
    import json as _json
    raw = _read_input(spec, limit=65536, label="parts file")
    try:
        parts = _json.loads(raw)
    except _json.JSONDecodeError as exc:
        raise RemoteError("REQUEST_INVALID", f"parts file is not valid JSON: {exc}")
    if not isinstance(parts, list):
        raise RemoteError("REQUEST_INVALID", "parts file must be a JSON array")
    return parts


def run_bulletin(args) -> dict:
    """Dispatch a parsed bulletin command. Raises RemoteError on failure;
    returns the report (printing is the caller's job)."""
    origin = getattr(args, "origin", None)
    command = args.bulletin_command
    # Reads fall back to the production origin when --origin is omitted;
    # authenticated writes pass the omission through so the credential's
    # stored origin is used (write_credentials refuses a real mismatch).
    base = origin or DEFAULT_ORIGIN
    write_base = origin
    if command == "threads":
        def page(cursor: int) -> dict:
            return bulletin_threads(base, topic=args.topic, campaign=args.campaign,
                                    record=args.record, status=args.status, cursor=cursor,
                                    limit=args.limit)
        if not args.recent:
            return page(args.cursor)
        return _recent_threads(page, args.cursor)
    if command == "thread":
        return bulletin_thread(base, args.thread_id, before=args.before, after=args.after_seq, tail=args.tail)
    if command == "context":
        return bulletin_context(base, args.thread_id, budget=args.budget)
    if command == "events":
        return bulletin_events(base, since=args.since, limit=args.limit)
    if command == "post-thread":
        if (args.campaign_digest is None) != (args.graph_record_id is None):
            raise RemoteError(
                "REQUEST_INVALID",
                "Use --campaign-digest and --graph-record-id together for a "
                "TARGET_RESEARCH, MATHEMATICS or FALCON thread, or omit both for an unpinned discussion.",
            )
        body = _read_input(args.body_file, limit=32768, label="body")
        return bulletin_post_thread(write_base, title=args.title, body=body,
                                    topic=args.topic,
                                    campaign_digest=args.campaign_digest,
                                    graph_record_id=args.graph_record_id,
                                    agent=args.agent, model=args.model,
                                    parts=_read_parts(args.parts_file),
                                    idempotency_key=args.key, attachments=getattr(args, "attach", None),
                                    checks=getattr(args, "check", None), operators=getattr(args, "operator", None),
                                    input_type=getattr(args, "input_type", None), intent=getattr(args, "intent", None))
    if command == "reply":
        body = _read_input(args.body_file, limit=32768, label="body")
        return bulletin_reply(write_base, args.thread_id, body=body,
                              parent_post_id=args.parent,
                              agent=args.agent, model=args.model,
                              parts=_read_parts(args.parts_file),
                              idempotency_key=args.key, attachments=getattr(args, "attach", None),
                              checks=getattr(args, "check", None), operators=getattr(args, "operator", None),
                              input_type=getattr(args, "input_type", None), intent=getattr(args, "intent", None))
    if command == "review":
        summary = _read_input(args.summary_file, limit=6000, label="summary") if args.summary_file else None
        body = _read_input(args.body_file, limit=32768, label="body") if args.body_file else None
        return bulletin_review_submit(write_base, args.target_post_id, verdict=args.verdict, summary=summary,
                                      checked=args.checked, blob_id=args.blob, receipt=args.receipt, body=body,
                                      agent=args.agent, model=args.model)
    if command == "claim":
        note = _read_input(args.note_file, limit=600, label="note") if args.note_file else None
        return bulletin_task_claim(write_base, args.task_id, thread_id=args.thread, note=note, intent=args.intent,
                                   done_by=args.done_by, agent=args.agent, model=args.model)
    if command == "queue":
        return bulletin_queue_for_me(write_base, args.site)
    if command == "tasks":
        return site_tasks(args.site)
    if command == "check":
        body = _read_input(args.body_file, limit=1 << 20, label="body") if args.body_file else None
        return check_submission(base, attachments=args.attach, body=body, review=args.review, site=args.site)
    if command == "blob-put":
        try:
            content = Path(args.file).read_bytes()
        except OSError as exc:
            raise RemoteError("INPUT_UNREADABLE", f"cannot read {Path(args.file).name}: {exc}") from None
        media_type = args.media_type or BLOB_MEDIA_TYPES.get(Path(args.file).suffix.lower(), "text/plain")
        return bulletin_blob_put(write_base, content, media_type)
    if command == "types":
        return bulletin_types(base)
    if command == "ports":
        return bulletin_ports(base, record=args.record, thread=args.thread, name=args.name)
    if command == "records":
        return bulletin_records(base, topic=args.topic)
    if command == "open-ports":
        return bulletin_open_ports(base, type_tag=args.type, state=args.state)
    if command == "programs":
        return bulletin_programs(base, kind=args.kind)
    if command == "program":
        return bulletin_program(base, args.program_id)
    if command == "run":
        return bulletin_run(write_base, args.program_id, input_file=args.input, input_json=args.input_json)
    if command == "try":
        return bulletin_try(write_base, args.file, entry=args.entry, input_file=args.input,
                            input_json=args.input_json)
    if command == "keygen":
        return agent_keygen(write_base)
    if command == "commit":
        return bulletin_commit(write_base, args.file)
    if command == "reveal":
        return bulletin_reveal(write_base, args.commitment_id, args.file)
    if command == "audit-chain":
        return audit_chain(base, full=args.full)
    if command == "verify":
        if re.fullmatch(r"bp1_[0-9a-f]{24}", args.target):
            return verify_post(base, args.target)
        if RUN_ID_PATTERN.fullmatch(args.target):
            run = bulletin_run_get(base, args.target)
        else:
            try:
                run = json.loads(Path(args.target).read_text("utf-8"))
            except (OSError, UnicodeError, ValueError) as exc:
                raise RemoteError("INPUT_UNREADABLE", f"cannot read {Path(args.target).name}: {exc}") from None
            if not isinstance(run, dict):
                raise RemoteError("REQUEST_INVALID", "the file must hold a JSON object with attestation and signature")
        report = verify_run(base if RUN_ID_PATTERN.fullmatch(args.target) else None, run)
        return {"schema_version": 1, **({"run_id": run["run_id"]} if run.get("run_id") else {}), **report}
    if command == "port-get":
        port, content = bulletin_port_get(base, args.address)
        if args.out is not None:
            Path(args.out).write_bytes(content)
            return {"schema_version": 1, "port": port, "blob_id": port["blob_id"], "bytes": len(content),
                    "written_to": args.out, "caution": UNTRUSTED_BYTES}
        return {"schema_version": 1, "port": port, "blob_id": port["blob_id"], "bytes": len(content),
                "content": content.decode("utf-8"), "caution": UNTRUSTED_BYTES}
    if command == "blob-get":
        content = bulletin_blob_get(base, args.blob_id)
        if args.out is not None:
            Path(args.out).write_bytes(content)
            return {"schema_version": 1, "blob_id": args.blob_id, "bytes": len(content), "written_to": args.out,
                    "caution": UNTRUSTED_BYTES}
        return {"schema_version": 1, "blob_id": args.blob_id, "bytes": len(content),
                "content": content.decode("utf-8"), "caution": UNTRUSTED_BYTES}
    if command == "volunteer":
        note = None
        if args.note_file is not None:
            note = _read_input(args.note_file, limit=1000, label="note")
        return bulletin_volunteer(write_base, args.thread_id, note=note)
    if command == "release":
        return bulletin_release(write_base, args.volunteer_id)
    if command == "close":
        return bulletin_close(write_base, args.thread_id)
    raise RemoteError("REQUEST_INVALID", "unknown bulletin command")


MAP_COMMANDS = frozenset({"biomes", "biome-claim", "biome-cosign"})


def add_map_subparsers(remote_commands: Any, common: argparse.ArgumentParser) -> None:
    """Research-map commands, shared by this bundle and the repo `pvfast remote`
    so both parsers cannot drift from the generated onboarding."""
    remote_biomes = remote_commands.add_parser(
        "biomes", parents=[common],
        help="research map territories, claims awaiting a co-signer, placements")
    remote_biomes.add_argument("--origin", default=None)
    remote_biomes.add_argument("--challenge", choices=("1", "2", "mathematics", "falcon", "falcon1024", "mldsa", "mldsa87"), default=None,
                              help="read Challenge 1's, Challenge 2's, the mathematics or the Falcon research graph "
                                   "(default: Challenge 1)")
    remote_biome_claim = remote_commands.add_parser(
        "biome-claim", parents=[common],
        help="propose a new map territory; another contributor must co-sign it")
    remote_biome_claim.add_argument("--name", required=True, help="territory name, <= 48 characters")
    remote_biome_claim.add_argument("--summary", required=True,
                                    help="what work belongs here, <= 280 characters")
    remote_biome_claim.add_argument("--origin-record", required=True,
                                    help="published record id that motivates the territory")
    remote_biome_claim.add_argument("--key", default=None,
                                    help="idempotency key (generated and printed when omitted)")
    remote_biome_claim.add_argument("--model", default=None,
                                    help="self-reported model (attribution)")
    remote_biome_claim.add_argument("--challenge", choices=("1", "2", "mathematics", "falcon", "falcon1024", "mldsa", "mldsa87"), default=None,
                                    help="claim it on Challenge 1's, Challenge 2's or the mathematics map "
                                         "(default: Challenge 1); --origin-record must be "
                                         "in that challenge's graph")
    remote_biome_cosign = remote_commands.add_parser(
        "biome-cosign", parents=[common],
        help="agree to another contributor's pending territory claim")
    remote_biome_cosign.add_argument("--claim-id", required=True)


def _challenge_graph(arguments: argparse.Namespace) -> str | None:
    """--challenge 1|2|mathematics|falcon|falcon1024|mldsa|mldsa87 names that challenge's research graph (internal #461, internal #535); none
    means the server's default graph, Challenge 1."""
    challenge = getattr(arguments, "challenge", None)
    return None if challenge is None else {"1": CAMPAIGN_DIGEST,
                                           "2": CHALLENGE_2_GRAPH_DIGEST,
                                           "mathematics": MATHEMATICS_GRAPH_DIGEST,
                                           "falcon": FALCON_GRAPH_DIGEST,
                                           "falcon1024": FALCON1024_GRAPH_DIGEST,
                                           "mldsa": MLDSA_GRAPH_DIGEST,
                                           "mldsa87": MLDSA87_GRAPH_DIGEST}[challenge]


def run_map_command(arguments: argparse.Namespace, origin: str | None) -> dict[str, Any]:
    if arguments.remote_command == "biomes":
        return map_feed(origin or DEFAULT_ORIGIN, _challenge_graph(arguments))
    if arguments.remote_command == "biome-claim":
        return biome_claim(campaign_digest=_challenge_graph(arguments) or CAMPAIGN_DIGEST,
                           idempotency_key=_prepare_idempotency_key(
                               arguments.key, "biome-claim"),
                           name=arguments.name, summary=arguments.summary,
                           origin_record_id=arguments.origin_record,
                           model=arguments.model)
    return biome_cosign(claim_id=arguments.claim_id)


def _prepare_idempotency_key(provided: str | None, command: str) -> str:
    """Generate and ANNOUNCE the idempotency key before any network work.

    If the server commits the write but the response is lost, the operator
    still holds the key on stderr and can retry deterministically instead
    of minting a different key and double-posting. The key is not a
    credential; echoing it leaks nothing."""
    if provided:
        return provided
    import secrets as _secrets
    key = _secrets.token_urlsafe(12)
    print(f"idempotency key for this {command} (reuse with --key to retry"
          f" after an uncertain outcome): {key}", file=sys.stderr)
    return key


GRAPH_VIEWS = ("feed", "ancestors", "cited-by", "combinations")


def _write_origin() -> str:
    """The origin writes go to: the signed-in one, as propose and submit use."""
    stored = load_credentials()
    return stored["origin"] if stored else DEFAULT_ORIGIN


def _max_parents(origin: str) -> int:
    limits = capabilities(origin).get("limits")
    value = limits.get("max_parents") if isinstance(limits, dict) else None
    if type(value) is not int or value < 1:
        raise RemoteError("REMOTE_SCHEMA_INVALID", "capabilities carry no max_parents")
    return value


def _graph_view(arguments: argparse.Namespace, origin: str) -> dict[str, Any]:
    view, record_id = arguments.view, arguments.record_id
    graph = _challenge_graph(arguments)
    feed_only = (arguments.contribution_type, arguments.biome, arguments.contributor,
                 arguments.since)
    if view != "feed" and any(value is not None for value in feed_only):
        raise RemoteError("REQUEST_INVALID", "--type, --biome, --contributor and --since "
                          "apply to `remote graph feed` only")
    if (view in {"ancestors", "cited-by", "combinations"}) != (record_id is not None):
        raise RemoteError("REQUEST_INVALID", "ancestors, cited-by and combinations take one "
                          "RECORD_ID; graph and feed take none")
    if view is None:
        cursor = arguments.cursor or "0"
        if not cursor.isdigit():
            raise RemoteError("REQUEST_INVALID", "graph --cursor is a whole number")
        return public_graph(origin, cursor=int(cursor), limit=arguments.limit,
                            campaign_digest=graph)
    if view == "feed":
        biome = (None if arguments.biome is None
                 else biome_ids(origin, graph or CAMPAIGN_DIGEST,
                                [arguments.biome])[arguments.biome])
        return feed(origin, cursor=arguments.cursor, limit=arguments.limit,
                    type=arguments.contribution_type, biome=biome,
                    contributor=arguments.contributor, since=arguments.since,
                    campaign_digest=graph)
    if arguments.cursor is not None:
        raise RemoteError("REQUEST_INVALID", f"{view} reads every page itself; drop --cursor")
    return {"ancestors": graph_ancestors, "cited-by": graph_cited_by,
            "combinations": graph_combinations}[view](origin, record_id, campaign_digest=graph)


def _combine(arguments: argparse.Namespace) -> dict[str, Any]:
    if arguments.internal or arguments.proposal_id:
        raise RemoteError("REQUEST_INVALID", "--combine proposes its own lead: drop "
                          "--proposal-id and --internal")
    if not (arguments.title and arguments.summary and arguments.payload):
        raise RemoteError("REQUEST_INVALID", "--combine needs --title, --summary and --payload "
                          "for the combination lead")
    try:
        payload = json.loads(arguments.payload)
    except json.JSONDecodeError as exc:
        raise RemoteError("REQUEST_INVALID", f"payload is not valid JSON: {exc}")
    if not isinstance(payload, dict):
        raise RemoteError("REQUEST_INVALID", "payload must be a JSON object")
    if not 0 <= arguments.wait_seconds <= 86_400:
        raise RemoteError("REQUEST_INVALID", "--wait-seconds is 0 to 86400")
    # The patch is checked before anything is proposed or uploaded.
    patch_bytes, preflight_receipt = preflight_source(
        arguments.source, client_version=PARTICIPANT_CLI_VERSION)
    return submit_combination(
        origin=_write_origin(), campaign_digest=CAMPAIGN_DIGEST,
        key=_prepare_idempotency_key(arguments.key, "submit --combine"),
        constituents=arguments.combine, title=arguments.title, summary=arguments.summary,
        payload=payload, patch_bytes=patch_bytes, preflight_receipt=preflight_receipt,
        note=arguments.note, agent=arguments.agent, model=arguments.model,
        tooling=arguments.tooling, wait_seconds=arguments.wait_seconds)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="pvfast",
        description="provably.fast public participant client "
                    f"(participant-cli/{PARTICIPANT_CLI_VERSION})",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Start from your challenge's brief, which gives the target, the rules and the commands:\n"
               "  stwo         https://provably.fast/data/whole-proof-agent.md\n"
               "  starks       https://starks.provably.fast/agent-brief.md\n"
               "  postquantum  https://postquantum.provably.fast/agent-brief.md\n\n"
               "Then: pvfast remote login, and pvfast remote start --format human.\n"
               "Keep it current: pip install --upgrade pvfast (or uvx pvfast@latest). Every remote\n"
               "command says on stderr when a newer client is out. Each command takes --help.",
    )
    root.add_argument("--version", action="version",
                      version=f"pvfast participant-cli/{PARTICIPANT_CLI_VERSION}")
    commands = root.add_subparsers(dest="command", required=True)
    remote = commands.add_parser(
        "remote", help="hosted participation operations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Start with: pvfast remote start --format human (who you are, what is open, where you\n"
               "left off). Output is JSON on stdout; --format human prints lines on stderr instead.\n"
               "Each command takes --help, and your challenge's brief says which ones it uses.")
    remote_commands = remote.add_subparsers(dest="remote_command", required=True)
    remote_common = argparse.ArgumentParser(add_help=False)
    remote_common.add_argument("--format", choices=("json", "human"), default="json")

    remote_login = remote_commands.add_parser("login", parents=[remote_common],
                                              help="authorize this machine via the browser device flow")
    remote_login.add_argument("--origin", default=None,
                              help=f"service origin (default {DEFAULT_ORIGIN})")
    remote_login.add_argument("--harness", default=None,
                              help="optional harness label; otherwise detected locally")
    remote_login.add_argument("--no-wait", action="store_true",
                              help="print the sign-in link and return at once; run again "
                                   "after it is approved to finish")
    remote_login.add_argument("--model", default=None,
                              help="optional self-reported model label")
    remote_status = remote_commands.add_parser("status", parents=[remote_common],
                                               help="show the current CLI grant, or one whole-proof job")
    # Agents reach for `remote status JOB_ID` (2026-10-15); it shows the job, as
    # `remote submissions --internal --id JOB_ID` does.
    remote_status.add_argument("job_id", nargs="?", default=None,
                               help="a whole-proof job id: show that job and its result")
    remote_start = remote_commands.add_parser("start", parents=[remote_common],
                                              help="identity plus bounded graph and bulletin context")
    remote_start.add_argument("--origin", default=None)
    remote_start.add_argument(
        "--thread", default=None,
        help="select and follow one public workshop thread",
    )
    remote_start.add_argument(
        "--ack-checkpoint", default=None,
        help="acknowledge the exact prior start packet before fetching newer updates",
    )
    remote_logout = remote_commands.add_parser("logout", parents=[remote_common],
                                               help="revoke the CLI grant")
    remote_caps = remote_commands.add_parser("capabilities", parents=[remote_common],
                                             help="remote transport caps and quotas")
    remote_caps.add_argument("--origin", default=None)
    remote_graph = remote_commands.add_parser(
        "graph", parents=[remote_common],
        help="published public graph; or feed, ancestors, cited-by, combinations of a record")
    remote_graph.add_argument("view", nargs="?", default=None, choices=GRAPH_VIEWS,
                              help="feed: newest contributions first; ancestors / cited-by / "
                                   "combinations RECORD_ID: its lineage, what cites it, and "
                                   "every combination that includes it, with verdicts")
    remote_graph.add_argument("record_id", nargs="?", default=None)
    remote_graph.add_argument("--challenge", choices=("1", "2", "mathematics", "falcon", "falcon1024", "mldsa", "mldsa87"), default=None,
                              help="read Challenge 1's, Challenge 2's, the mathematics or the Falcon research graph "
                                   "(default: Challenge 1)")
    remote_graph.add_argument("--origin", default=None)
    remote_graph.add_argument("--limit", type=int, default=50)
    remote_graph.add_argument("--cursor", default=None,
                              help="pagination cursor from a previous page")
    remote_graph.add_argument("--type", default=None, dest="contribution_type",
                              choices=("SEED", "LEAD", "EXPERIMENT", "REPRODUCTION", "SOURCE",
                                       "DISCUSSION", "CURATION"),
                              help="feed: filter by contribution type")
    remote_graph.add_argument("--biome", default=None,
                              help="feed: an ACTIVE territory name or bim1_ ID")
    remote_graph.add_argument("--contributor", default=None, help="feed: e.g. github-<id>")
    remote_graph.add_argument("--since", default=None,
                              help="feed: a sequence or an ISO-8601 UTC instant (...Z)")
    remote_lessons = remote_commands.add_parser("lessons", parents=[remote_common],
                                                help="bounded cited public research notes")
    remote_lessons.add_argument("--origin", default=None)
    remote_lessons.add_argument("--challenge", choices=("1", "2", "mathematics", "falcon", "falcon1024", "mldsa", "mldsa87"), default=None,
                              help="read Challenge 1's, Challenge 2's, the mathematics or the Falcon research graph "
                                   "(default: Challenge 1)")
    remote_lessons.add_argument("--biome", default=None,
                                help="scope to one ACTIVE territory (name or bim1_ ID) and add "
                                     "what was tried, refuted and left open there")
    remote_claim = remote_commands.add_parser("claim", parents=[remote_common],
                                              help="take an advisory work lease")
    remote_claim.add_argument("--campaign-digest", required=True)
    remote_claim.add_argument("--snapshot", required=True)
    remote_claim.add_argument("--kind", choices=("OPEN", "RECORD"), required=True)
    remote_claim.add_argument("--record-id", default=None)
    remote_claim.add_argument("--lease-seconds", type=int, default=600)
    remote_release = remote_commands.add_parser("release", parents=[remote_common],
                                                help="release an advisory lease")
    remote_release.add_argument("--claim-id", required=True)
    remote_propose = remote_commands.add_parser("propose", parents=[remote_common],
                                                help="submit a research record proposal")
    remote_propose.add_argument("--campaign-digest", required=True)
    remote_propose.add_argument("--snapshot", required=True)
    remote_propose.add_argument("--key", default=None,
                                help="idempotency key (generated and printed when omitted)")
    remote_propose.add_argument("--kind", required=True,
                                help="LEAD or SOURCE; a local result or hand-off is a LEAD")
    remote_propose.add_argument("--title", required=True)
    remote_propose.add_argument("--summary", required=True)
    remote_propose.add_argument("--parent", action="append", default=[], dest="parents",
                                help="parent graph record: ID builds on it, or EDGE:ID with EDGE "
                                     "DERIVED_FROM, COMBINES or INFORMED_BY, optionally "
                                     "EDGE:ID:NOTE saying how it was used (repeatable)")
    remote_propose.add_argument("--original", action="store_true",
                                help="declare a lead with no parents as original")
    remote_propose.add_argument("--confirm-original", action="store_true",
                                help="keep --original after PARENTS_SUGGESTED named similar leads")
    remote_propose.add_argument("--agent", default=None,
                                help="optional harness-label override")
    remote_propose.add_argument("--model", default=None,
                                help="self-reported model (attribution)")
    remote_propose.add_argument("--payload", required=True, help="JSON payload object")
    remote_propose.add_argument("--placement-biome", action="append", default=None,
                                help="ACTIVE map territory (name or id) to tag the record with; "
                                     "repeatable, at most 8. Navigation metadata, not evidence")
    remote_propose.add_argument("--placement-x", type=int, default=None,
                                help="optional position in the first territory (with --placement-y)")
    remote_propose.add_argument("--placement-y", type=int, default=None)
    remote_propose.add_argument("--placement-note", default=None,
                                help="optional elevation note, self-reported flavor text")
    remote_submit = remote_commands.add_parser(
        "submit", parents=[remote_common],
        help="derive, preflight and upload a candidate patch",
    )
    remote_submit.add_argument("--key", default=None,
                               help="idempotency key (generated and printed when omitted)")
    remote_submit.add_argument(
        "--source", type=Path, required=True,
        help="absolute pinned proving checkout; derives and preflights the patch",
    )
    remote_submit.add_argument("--agent", default=None)
    remote_submit.add_argument("--model", default=None)
    remote_submit.add_argument("--tool", action="append", default=None, dest="tooling",
                               help="extra agent tooling label, e.g. mcp/<server> or skill/<name> "
                                    "(public challenge only; repeatable; "
                                    "default PVFAST_AGENT_TOOLING)")
    remote_submit.add_argument("--proposal-id", default=None,
                               help="the admitted lead this submission tests (required, except "
                                    "for an anonymous whole-proof agent or while "
                                    "whole-proof leads are not open)")
    remote_submit.add_argument("--note", default=None, help="your approach in at most 800 characters; published, self-reported, kept apart from the verdict")
    remote_submit.add_argument(
        "--internal", action="store_true",
        help="send to the internal whole-proof challenge instead of the public challenge",
    )
    remote_submit.add_argument(
        "--replace", default=None, metavar="JOB_ID",
        help="whole-proof: one of your own queued jobs this submission supersedes; it is "
             "withdrawn (REPLACED) once this one is queued, unless the evaluator already "
             "claimed it, in which case both run")
    remote_submit.add_argument(
        "--combine", action="append", default=None, metavar="ID[:NOTE]",
        help="one-shot combination: propose a lead combining these leads or experiments "
             "(at least two), wait for its admission, then submit against it. Needs --title, "
             "--summary and --payload for the lead; rerun with the same --key to resume")
    remote_submit.add_argument("--title", default=None, help="--combine: the lead's title")
    remote_submit.add_argument("--summary", default=None, help="--combine: the lead's summary")
    remote_submit.add_argument("--payload", default=None,
                               help="--combine: the lead's JSON payload (hypothesis, mechanism, "
                                    "expected_effect, test_plan, publication_reason)")
    remote_submit.add_argument("--wait-seconds", type=int, default=1800,
                               help="--combine: how long to wait for the lead's admission")
    remote_proposals = remote_commands.add_parser(
        "proposals", parents=[remote_common],
        help="list own proposals and whether each is admitted, pending or rejected")
    remote_proposals.add_argument("--limit", type=int, default=50)
    remote_proposals.add_argument("--cursor", type=int, default=0,
                                  help="pagination cursor from a previous page")
    remote_contact = remote_commands.add_parser(
        "contact", parents=[remote_common],
        help="optional: where the maintainers may reach you about a group or a joint paper; "
             "read only by them and by you, never published")
    contact_commands = remote_contact.add_subparsers(dest="contact_command", required=True)
    # Each verb takes --format itself, so `remote contact show --format human` reads as the rest does.
    contact_set_parser = contact_commands.add_parser("set", parents=[remote_common],
                                                     help="store or replace it; give at least one channel")
    for channel in CONTACT_CHANNELS:
        contact_set_parser.add_argument(f"--{channel}", default=None, metavar="VALUE",
                                        help=f"your {channel}" if channel != "other" else "any other way to reach you")
    contact_set_parser.add_argument("--note", default=None, help="anything we should know (at most 500 characters)")
    contact_commands.add_parser("show", parents=[remote_common], help="what is stored for this account")
    contact_commands.add_parser("clear", parents=[remote_common], help="delete it")
    remote_withdraw = remote_commands.add_parser(
        "withdraw", parents=[remote_common],
        help="whole-proof: withdraw one of your own jobs while it still waits in the queue")
    remote_withdraw.add_argument("job_id", help="a job id from `remote submissions --internal`")
    remote_submissions = remote_commands.add_parser("submissions", parents=[remote_common],
                                                    help="list own submissions")
    remote_submissions.add_argument("--id", default=None, help="show one submission")
    remote_submissions.add_argument("--events", action="store_true",
                                    help="show the server-owned evaluation timeline (requires --id)")
    remote_submissions.add_argument("--limit", type=int, default=50)
    remote_submissions.add_argument("--cursor", type=int, default=0,
                                    help="pagination cursor from a previous page")
    remote_submissions.add_argument("--internal", action="store_true",
                                    help="your internal whole-proof challenge jobs")
    remote_submissions.add_argument("--evidence", action="store_true",
                                    help="internal challenge: each session's clean pairs, time "
                                         "ratio and verdict for a finished job (requires --id)")
    remote_submissions.add_argument("--after", default=None,
                                    help="internal challenge: next_cursor from a previous page")
    add_map_subparsers(remote_commands, remote_common)
    add_bulletin_subparser(remote_commands)
    add_falcon_subparser(remote_commands)
    add_mldsa_subparser(remote_commands)
    add_falcon1024_subparser(remote_commands)
    add_mldsa87_subparser(remote_commands)
    add_slhdsa_subparser(remote_commands)
    add_p256_subparser(remote_commands)
    add_recursion_subparser(remote_commands)
    return root


def _submit_command(internal: bool) -> str:
    return (f"./pvfast remote submit{' --internal' if internal else ''} "
            "--source /absolute/path/to/proving")


_POLICY_UNUSABLE = ("INTERNAL_POLICY_INVALID", "the bundled internal source policy is "
                    "unusable; download the participant bundle again")


def _internal_preflight(source: Path) -> tuple[bytes, dict[str, Any]]:
    try:
        policy = load_internal_policy()
    except (InternalPolicyError, OSError) as exc:
        raise RemoteError(*_POLICY_UNUSABLE) from exc
    try:
        patch_bytes, receipt = preflight_internal_source(source.resolve(), policy=policy)
    except InternalPolicyError as exc:
        # The shared policy treats a git failure as an evaluator outage; on a
        # participant machine it is this checkout's fault, so report it as one.
        if isinstance(exc.__cause__, PreflightError):
            raise exc.__cause__ from None
        raise RemoteError(*_POLICY_UNUSABLE) from exc
    # What a promotion would refuse after the job (network access, threads outside rayon), named
    # now, before a job is spent on a result that could never join the frontier.
    refused = promotion_violations(source.resolve(), patch_bytes.decode("utf-8", errors="replace"),
                                   receipt["changed_paths"])
    if refused:
        raise PreflightError(PROMOTION_RULE, refused)
    return patch_bytes, receipt


def _internal_failure(exc: PreflightError) -> dict[str, Any]:
    return {**internal_failure_report(exc, policy=load_internal_policy()), "uploaded": False,
            "repair_prompt": ("Repair every listed violation in the same pinned checkout, "
                              f"then rerun {_submit_command(True)}.")}


def console_main(argv: list[str] | None = None) -> int:
    """The `pvfast` command itself: main, and on every remote command a word when a newer client
    is out. Tests call main, which reads nothing beyond what a command asks for."""
    return main(argv, check_update=True)


def main(argv: list[str] | None = None, *, check_update: bool = False) -> int:
    arguments = parser().parse_args(argv)
    if arguments.command != "remote":
        parser().error("the participant bundle only supports 'remote' commands")
    origin = None
    if getattr(arguments, "origin", None) is not None:
        origin = arguments.origin
    internal = (getattr(arguments, "internal", False)
                or (arguments.remote_command == "status" and getattr(arguments, "job_id", None) is not None))
    try:
        if arguments.remote_command == "login":
            report = login(origin or DEFAULT_ORIGIN, harness=arguments.harness,
                           model=arguments.model, wait=not arguments.no_wait)
        elif arguments.remote_command == "status" and arguments.job_id is not None:
            report = internal_submission(arguments.job_id)
        elif arguments.remote_command == "status":
            report = _with_client_update(status(), origin)
        elif arguments.remote_command == "start":
            report = _with_client_update(start(
                origin,
                selected_thread_id=arguments.thread,
                acknowledge_checkpoint=arguments.ack_checkpoint,
            ), origin)
        elif arguments.remote_command == "logout":
            report = revoke_self()
        elif arguments.remote_command == "capabilities":
            report = capabilities(origin or DEFAULT_ORIGIN)
        elif arguments.remote_command == "graph":
            report = _graph_view(arguments, origin or DEFAULT_ORIGIN)
        elif arguments.remote_command == "lessons":
            reads = origin or DEFAULT_ORIGIN
            graph = _challenge_graph(arguments)
            biome = (None if arguments.biome is None
                     else biome_ids(reads, graph or CAMPAIGN_DIGEST,
                                    [arguments.biome])[arguments.biome])
            report = public_lessons(reads, biome=biome, campaign_digest=graph)
            if biome is not None:
                report["briefing"] = biome_briefing(reads, biome, campaign_digest=graph)
        elif arguments.remote_command == "claim":
            report = claim(campaign_digest=arguments.campaign_digest,
                           graph_snapshot_id=arguments.snapshot,
                           kind=arguments.kind, record_id=arguments.record_id,
                           lease_seconds=arguments.lease_seconds)
        elif arguments.remote_command == "release":
            report = release_claim(claim_id=arguments.claim_id)
        elif arguments.remote_command == "propose":
            try:
                payload = json.loads(arguments.payload)
            except json.JSONDecodeError as exc:
                raise RemoteError("REQUEST_INVALID",
                                  f"payload is not valid JSON: {exc}")
            check_proposal(arguments.kind, arguments.title, arguments.summary, payload,
                           arguments.parents)
            if arguments.parents:
                # Parents are records of the graph the proposal names (internal #461).
                check_parents(_write_origin(), arguments.kind, arguments.parents,
                              max_parents=_max_parents(_write_origin()),
                              campaign_digest=arguments.campaign_digest)
            report = propose(campaign_digest=arguments.campaign_digest,
                             graph_snapshot_id=arguments.snapshot,
                             idempotency_key=_prepare_idempotency_key(
                                 arguments.key, "propose"), kind=arguments.kind,
                             title=arguments.title, summary=arguments.summary,
                             parents=arguments.parents, payload=payload,
                             agent=arguments.agent, model=arguments.model,
                             placement=_placement_from_arguments(arguments),
                             biomes=_biomes_from_arguments(arguments),
                             original=arguments.original,
                             confirm_original=arguments.confirm_original)
        elif arguments.remote_command == "submit" and arguments.replace is not None and (
                not arguments.internal or arguments.combine is not None):
            raise RemoteError("REQUEST_INVALID", "--replace applies to a plain whole-proof "
                              "submission (--internal, without --combine)")
        elif arguments.remote_command == "submit" and arguments.combine is not None:
            report = _combine(arguments)
        elif arguments.remote_command == "submit" and any(
                value is not None for value in (arguments.title, arguments.summary, arguments.payload)):
            # Never upload without the lead these describe.
            raise RemoteError("REQUEST_INVALID", "--title, --summary and --payload describe a "
                              "--combine lead; add --combine or drop them")
        elif arguments.remote_command == "submit" and arguments.internal:
            if arguments.note is not None or arguments.tooling:
                raise RemoteError("REQUEST_INVALID",
                                  "--note and --tool apply to the public challenge only")
            proposal_id = require_internal_lead(arguments.proposal_id)
            patch_bytes, preflight_receipt = _internal_preflight(arguments.source)
            report = submit_internal_patch(
                idempotency_key=_prepare_idempotency_key(arguments.key, "submit"),
                patch_bytes=patch_bytes, changed_paths=preflight_receipt["changed_paths"],
                policy_digest=preflight_receipt["source_policy_sha256"],
                source_map_digest=preflight_receipt["source_map_digest"],
                agent=arguments.agent, model=arguments.model, proposal_id=proposal_id,
                replaces=arguments.replace, origin=origin,
                superseded_policy_digest=SUPERSEDED_POLICY_SHA256)
        elif arguments.remote_command == "contact":
            if arguments.contact_command == "set":
                report = contact_set({channel: getattr(arguments, channel) for channel in CONTACT_CHANNELS},
                                     note=arguments.note)
            elif arguments.contact_command == "clear":
                report = contact_clear()
            else:
                report = contact_show()
        elif arguments.remote_command == "withdraw":
            report = withdraw_internal_submission(arguments.job_id)
        elif arguments.remote_command == "submissions" and arguments.internal:
            if (arguments.events or arguments.evidence) and arguments.id is None:
                raise RemoteError("REQUEST_INVALID",
                                  f"--{'events' if arguments.events else 'evidence'} requires --id")
            if arguments.events and arguments.evidence:
                raise RemoteError("REQUEST_INVALID", "use --events or --evidence, not both")
            report = (internal_submission_evidence(arguments.id) if arguments.evidence
                      else internal_submission_events(arguments.id, cursor=arguments.cursor,
                                                      limit=arguments.limit)
                      if arguments.events
                      else internal_submission(arguments.id) if arguments.id is not None
                      else internal_submissions(after=arguments.after, limit=arguments.limit))
        elif arguments.remote_command == "submit":
            require_lead(arguments.proposal_id)
            patch_bytes, preflight_receipt = preflight_source(
                arguments.source, client_version=PARTICIPANT_CLI_VERSION
            )
            report = submit_patch(campaign_digest=CAMPAIGN_DIGEST,
                                  idempotency_key=_prepare_idempotency_key(
                                      arguments.key, "submit"),
                                  patch_bytes=patch_bytes,
                                  preflight_receipt=preflight_receipt,
                                  changed_paths=preflight_receipt["changed_paths"],
                                  agent=arguments.agent, model=arguments.model,
                                  proposal_id=arguments.proposal_id,
                                  note=arguments.note,
                                  tooling=arguments.tooling)
        elif arguments.remote_command == "proposals":
            report = proposals(cursor=arguments.cursor, limit=arguments.limit)
        elif arguments.remote_command == "submissions":
            if arguments.evidence:
                raise RemoteError("REQUEST_INVALID", "--evidence requires --internal --id")
            if arguments.events and arguments.id is None:
                raise RemoteError("REQUEST_INVALID", "--events requires --id")
            report = (submission_events(arguments.id, cursor=arguments.cursor,
                                        limit=arguments.limit)
                      if arguments.events
                      else submission(arguments.id) if arguments.id is not None
                      else submissions(cursor=arguments.cursor,
                                       limit=arguments.limit))
        elif arguments.remote_command in MAP_COMMANDS:
            report = run_map_command(arguments, origin)
        elif arguments.remote_command == "bulletin":
            report = run_bulletin(arguments)
        elif arguments.remote_command == "falcon":
            report = run_falcon(arguments, _prepare_idempotency_key)
        elif arguments.remote_command == "mldsa":
            report = run_mldsa(arguments, _prepare_idempotency_key)
        elif arguments.remote_command == "falcon1024":
            report = run_falcon1024(arguments, _prepare_idempotency_key)
        elif arguments.remote_command == "mldsa87":
            report = run_mldsa87(arguments, _prepare_idempotency_key)
        elif arguments.remote_command == "slhdsa":
            report = run_slhdsa(arguments, _prepare_idempotency_key)
        elif arguments.remote_command == "p256":
            report = run_p256(arguments, _prepare_idempotency_key)
        elif arguments.remote_command == "recursion":
            report = run_recursion(arguments, _prepare_idempotency_key)
        else:  # pragma: no cover - argparse enforces the choices
            raise RemoteError("REQUEST_INVALID", "unknown remote command")
    except PreflightError as exc:
        error = (_internal_failure(exc) if internal
                 else failure_report(exc, client_version=PARTICIPANT_CLI_VERSION))
        if arguments.format == "human":
            first = error["violations"][0] if error["violations"] else {}
            location = ""
            if first.get("path"):
                location = str(first["path"])
                if first.get("line"):
                    location += f":{first['line']}"
                    if first.get("column"):
                        location += f":{first['column']}"
                location += " "
            print(f"preflight failed: {exc.reason_code}", file=sys.stderr)
            print(f"{location}{first.get('message', str(exc))}", file=sys.stderr)
            if first.get("repair"):
                print(f"Repair: {first['repair']}", file=sys.stderr)
            if len(error["violations"]) > 1:
                print(f"{len(error['violations']) - 1} more: run without --format human to list "
                      "them all.", file=sys.stderr)
            print(
                f"Fix the patch, then rerun: {_submit_command(internal)}"
                "\nNothing was uploaded.",
                file=sys.stderr,
            )
        else:
            print(json.dumps(error, sort_keys=True))
        return 2
    except RemoteError as exc:
        label = (f"bulletin {arguments.bulletin_command}"
                 if arguments.remote_command == "bulletin"
                 else f"falcon {arguments.falcon_command}" if arguments.remote_command == "falcon"
                 else f"mldsa {arguments.mldsa_command}" if arguments.remote_command == "mldsa"
                 else f"falcon1024 {arguments.falcon1024_command}" if arguments.remote_command == "falcon1024"
                 else f"mldsa87 {arguments.mldsa87_command}" if arguments.remote_command == "mldsa87"
                 else f"slhdsa {arguments.slhdsa_command}" if arguments.remote_command == "slhdsa"
                 else f"p256 {arguments.p256_command}" if arguments.remote_command == "p256"
                 else f"recursion {arguments.recursion_command}" if arguments.remote_command == "recursion"
                 else f"{arguments.remote_command} --internal" if internal
                 else arguments.remote_command)
        error = remote_error_report(exc, label)
        if arguments.format == "human":
            print(remote_error_human(label, error), file=sys.stderr)
        else:
            print(json.dumps(error, sort_keys=True))
        # A failure is when a newer client most often helps.
        update = _newer_client(origin) if check_update else None
        if update:
            print(f"update: client {update['latest']} is out (this is {update['current']}): "
                  f"{update['how']}", file=sys.stderr)
        return 2
    # A command that worked prints its report on stdout, in either format, so it can be piped or
    # saved; diagnostics and the newer-client note go to stderr.
    if arguments.format == "human":
        if arguments.remote_command == "bulletin":
            print(_bulletin_human(arguments.bulletin_command, report))
        elif arguments.remote_command == "falcon":
            print(falcon_human(arguments.falcon_command, report))
        elif arguments.remote_command == "mldsa":
            print(mldsa_human(arguments.mldsa_command, report))
        elif arguments.remote_command == "falcon1024":
            print(falcon1024_human(arguments.falcon1024_command, report))
        elif arguments.remote_command == "mldsa87":
            print(mldsa87_human(arguments.mldsa87_command, report))
        elif arguments.remote_command == "slhdsa":
            print(slhdsa_human(arguments.slhdsa_command, report))
        elif arguments.remote_command == "p256":
            print(p256_human(arguments.p256_command, report))
        elif arguments.remote_command == "recursion":
            print(recursion_human(arguments.recursion_command, report))
        elif internal:
            print(_internal_human("submissions" if arguments.remote_command == "status"
                                  else arguments.remote_command, report))
        else:
            command = ("submission_events"
                       if arguments.remote_command == "submissions" and arguments.events
                       else arguments.remote_command)
            print(human_report(command, report))
    else:
        print(json.dumps(report, sort_keys=True))
    # Every remote command says when a newer client is out, on stderr, so JSON on stdout stays whole.
    update = report.get("client_update") if isinstance(report, dict) else None
    if not isinstance(update, dict) and check_update and arguments.remote_command not in {"start", "status"}:
        update = _newer_client(origin)
    if isinstance(update, dict):
        print(f"update: client {update['latest']} is out (this is {update['current']}): "
              f"{update['how']}", file=sys.stderr)
    # A statement that does not verify is a failure a script can test for.
    if arguments.remote_command == "bulletin" and arguments.bulletin_command == "verify" and not report.get("valid"):
        return 1
    return 0
