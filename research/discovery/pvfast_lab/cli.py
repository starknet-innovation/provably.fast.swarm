from __future__ import annotations

import argparse
import datetime as dt
import functools
import http.server
import json
import os
import sys
from pathlib import Path

from .core import (
    CampaignError,
    InfrastructureError,
    classify_research_graph_evidence,
    export_site,
    load_json,
    load_results,
    run_candidate,
    validate_campaign,
    validate_results_for_campaign,
)
from .campaign_freeze import validate_frozen_linux_x86_campaign
from .research_graph import (
    ROLES,
    ResearchGraphError,
    append_research_record,
    campaign_digest,
    is_graph_only_campaign,
    load_research_record_input,
    load_research_graph,
    research_graph_contract,
    validate_graph_campaign,
)
from .hosted_map import HostedMapError, fetch_hosted_map, import_hosted_map
from .hosted_projection import HostedProjectionError, load_import_state
from .research_map import (
    ResearchMapError,
    append_map_record,
    effective_biomes,
    load_map_ledger,
    map_export,
    map_ledger_contract,
    make_biome_claim,
    make_map_intervention,
    make_placement,
    resolve_active_biome,
)
from .coordination import (
    CoordinationError,
    admit_human_seed,
    coordination_contract,
    validate_coordination_plan,
)
from .participation import (
    MAX_PATCH_BYTES,
    ParticipationError,
    claim_graph_record,
    find_graph_record,
    find_submission,
    inspect_campaign,
    list_active_claims,
    list_submissions,
    next_graph_work,
    participation_contract,
    project_graph_records,
    release_graph_claim,
    stage_submission,
)
from .supervision import SupervisorError, make_supervisor_profile


DEFAULT_SITE_DIRECTORY = Path(__file__).resolve().parents[1] / "site"
DEFAULT_INTAKE_QUEUE = Path(__file__).resolve().parents[1] / ".pvfast/submissions.jsonl"
DEFAULT_INTAKE_CAMPAIGN = (
    Path(__file__).resolve().parents[1]
    / "campaigns/stwo-simd-kernel-linux-x86-v1/campaign.json"
)


def _intake_projection(queue_path: Path, campaign_path: Path) -> dict:
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    submissions = list_submissions(queue_path.resolve(), campaign)
    return {
        "schema_version": 1,
        "truth_label": (
            "LOCAL_QUARANTINE_NOT_GRAPH_EVIDENCE"
            if submissions
            else "NO_LOCAL_SUBMISSIONS"
        ),
        "campaign_id": campaign["campaign_id"],
        "max_patch_bytes": MAX_PATCH_BYTES,
        "submissions": [
            {
                "submission_id": row["submission_id"],
                "state": row["state"],
                "campaign_id": row["campaign_id"],
                "patch_digest": row["patch_digest"],
                "patch_bytes": row["patch_bytes"],
                "actor_id": row["actor_id"],
                "model": row["model"],
                "title": row["title"],
                "summary": row["summary"],
                "parent_record_ids": row["parent_record_ids"],
                "submitted_at": row.get("submitted_at"),
                "execution_authorized": row["execution_authorized"],
            }
            for row in submissions
        ],
    }


class _NoStoreHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    """Keep the reviewed validator and its pinned evidence bytes in lockstep."""

    def __init__(
        self,
        *args: object,
        intake_queue: Path | None = None,
        intake_campaign: Path | None = None,
        **kwargs: object,
    ) -> None:
        self.intake_queue = intake_queue
        self.intake_campaign = intake_campaign
        super().__init__(*args, **kwargs)

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/data/intake.json":
            self._serve_intake(include_body=True)
            return
        super().do_GET()

    def do_HEAD(self) -> None:
        if self.path.split("?", 1)[0] == "/data/intake.json":
            self._serve_intake(include_body=False)
            return
        super().do_HEAD()

    def _serve_intake(self, *, include_body: bool) -> None:
        if self.intake_queue is None or self.intake_campaign is None:
            self.send_error(404)
            return
        try:
            payload = _intake_projection(self.intake_queue, self.intake_campaign)
            body = (
                json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("ascii")
        except (CampaignError, ParticipationError, OSError, ValueError):
            body = b'{"error":"local intake unavailable"}\n'
            self.send_response(422)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if include_body:
                self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        super().end_headers()


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="provably-fast-lab")
    commands = root.add_subparsers(dest="command", required=True)

    validate = commands.add_parser("validate-campaign")
    validate.add_argument("campaign", type=Path)

    validate_frozen = commands.add_parser("validate-frozen-linux-x86-campaign")
    validate_frozen.add_argument("campaign", type=Path)

    inspect = commands.add_parser("campaign-inspect")
    inspect.add_argument("--campaign", required=True, type=Path)

    commands.add_parser("participation-contract")

    run = commands.add_parser("candidate-run")
    run.add_argument("--campaign", required=True, type=Path)
    run.add_argument("--source", required=True, type=Path)
    run.add_argument("--patch", required=True, type=Path)
    run.add_argument("--candidate-id", required=True)
    run.add_argument("--agent-id", required=True)
    run.add_argument("--agent-model", required=True)
    run.add_argument("--results", required=True, type=Path)
    run.add_argument("--artifacts", required=True, type=Path)
    run.add_argument("--site-output", type=Path)
    run.add_argument("--profile", type=Path)
    run.add_argument("--graph", type=Path)

    export = commands.add_parser("export-site")
    export.add_argument("--campaign", required=True, type=Path)
    export.add_argument("--results", required=True, type=Path)
    export.add_argument("--artifacts", required=True, type=Path)
    export.add_argument("--source", type=Path)
    export.add_argument("--profile", type=Path)
    export.add_argument("--graph", type=Path)
    export.add_argument("--output", required=True, type=Path)

    commands.add_parser("graph-contract")

    graph_validate = commands.add_parser("graph-validate")
    graph_validate.add_argument("--campaign", required=True, type=Path)
    graph_validate.add_argument("--results", required=True, type=Path)
    graph_validate.add_argument("--artifacts", required=True, type=Path)
    graph_validate.add_argument("--source", type=Path)
    graph_validate.add_argument("--graph", required=True, type=Path)

    graph_append = commands.add_parser("graph-append")
    graph_append.add_argument("--campaign", required=True, type=Path)
    graph_append.add_argument("--results", required=True, type=Path)
    graph_append.add_argument("--artifacts", required=True, type=Path)
    graph_append.add_argument("--source", type=Path)
    graph_append.add_argument("--graph", required=True, type=Path)
    graph_append.add_argument("--record", required=True, type=Path)

    def graph_context(command: argparse.ArgumentParser) -> None:
        command.add_argument("--campaign", required=True, type=Path)
        command.add_argument("--results", required=True, type=Path)
        command.add_argument("--artifacts", required=True, type=Path)
        command.add_argument("--source", type=Path)
        command.add_argument("--graph", required=True, type=Path)

    graph_list = commands.add_parser("graph-list")
    graph_context(graph_list)
    graph_list.add_argument("--record-type")
    graph_list.add_argument("--role")
    graph_list.add_argument("--limit", type=int, default=100)
    graph_list.add_argument("--claims", type=Path)

    graph_show = commands.add_parser("graph-show")
    graph_context(graph_show)
    graph_show.add_argument("record_id")

    graph_next = commands.add_parser("graph-next")
    graph_context(graph_next)

    graph_claim = commands.add_parser("graph-claim")
    graph_context(graph_claim)
    graph_claim.add_argument("--claims", required=True, type=Path)
    graph_claim.add_argument("--record-id", required=True)
    graph_claim.add_argument("--actor-id", required=True)
    graph_claim.add_argument("--model", required=True)
    graph_claim.add_argument("--lease-minutes", type=int, default=60)
    graph_claim.add_argument("--allow-parallel", action="store_true")

    graph_release = commands.add_parser("graph-release")
    graph_release.add_argument("--campaign", required=True, type=Path)
    graph_release.add_argument("--claims", required=True, type=Path)
    graph_release.add_argument("--claim-id", required=True)
    graph_release.add_argument("--actor-id", required=True)

    submission_stage = commands.add_parser("submission-stage")
    graph_context(submission_stage)
    submission_stage.add_argument("--queue", required=True, type=Path)
    submission_stage.add_argument("--objects", required=True, type=Path)
    submission_stage.add_argument("--patch", required=True, type=Path)
    submission_stage.add_argument("--actor-id", required=True)
    submission_stage.add_argument("--model", required=True)
    submission_stage.add_argument("--title", required=True)
    submission_stage.add_argument("--summary", required=True)
    submission_stage.add_argument("--idempotency-key", required=True)
    submission_stage.add_argument("--parent-record", action="append", default=[])

    submission_list = commands.add_parser("submission-list")
    submission_list.add_argument("--campaign", required=True, type=Path)
    submission_list.add_argument("--queue", required=True, type=Path)

    submission_show = commands.add_parser("submission-show")
    submission_show.add_argument("--campaign", required=True, type=Path)
    submission_show.add_argument("--queue", required=True, type=Path)
    submission_show.add_argument("submission_id")

    commands.add_parser("coordination-contract")

    supervisor_profile = commands.add_parser("coordination-supervisor-profile")
    supervisor_profile.add_argument("--wall-seconds", required=True, type=int)
    supervisor_profile.add_argument("--max-output-bytes", required=True, type=int)
    supervisor_profile.add_argument("--aggregate-cpu-seconds", type=int)
    supervisor_profile.add_argument("--memory-bytes", type=int, default=8 * 1024**3)
    supervisor_profile.add_argument("--pids-max", type=int, default=256)
    supervisor_profile.add_argument("--workspace-bytes", type=int, default=16 * 1024**3)
    supervisor_profile.add_argument("--workspace-inodes", type=int, default=1_000_000)
    supervisor_profile.add_argument(
        "--forward-environment",
        action="append",
        choices=("ANTHROPIC_API_KEY", "OPENAI_API_KEY"),
        default=[],
    )

    coordination_validate = commands.add_parser("coordination-validate")
    coordination_validate.add_argument("--campaign", required=True, type=Path)
    coordination_validate.add_argument("--plan", required=True, type=Path)

    seed_admit = commands.add_parser("seed-admit")
    seed_admit.add_argument("--campaign", required=True, type=Path)
    seed_admit.add_argument("--results", required=True, type=Path)
    seed_admit.add_argument("--artifacts", required=True, type=Path)
    seed_admit.add_argument("--graph", required=True, type=Path)
    seed_admit.add_argument("--seed", required=True, type=Path)
    seed_admit.add_argument("--operator-id", required=True)

    commands.add_parser("map-contract")

    map_context = lambda command: (  # noqa: E731 - mirrors graph_context above
        command.add_argument("--campaign", required=True, type=Path),
        command.add_argument("--results", required=True, type=Path),
        command.add_argument("--artifacts", required=True, type=Path),
        command.add_argument("--source", type=Path),
        command.add_argument("--graph", required=True, type=Path),
        command.add_argument("--map", required=True, type=Path),
        command.add_argument(
            "--threads", type=Path, help="JSON list of visible thread ids"
        ),
    )

    map_claim = commands.add_parser("map-claim-biome")
    map_context(map_claim)
    map_claim.add_argument("--name", required=True)
    map_claim.add_argument("--summary", required=True)
    map_claim.add_argument("--origin-record", required=True)
    map_claim.add_argument("--actor-id", required=True)
    map_claim.add_argument("--model")
    map_claim.add_argument("--role", default="OPEN_EXPLORER", choices=sorted(ROLES))

    map_place = commands.add_parser("map-place")
    map_context(map_place)
    subject = map_place.add_mutually_exclusive_group(required=True)
    subject.add_argument("--record")
    subject.add_argument("--thread")
    map_place.add_argument("--biome", required=True)
    # Omit both for a tag without a position (internal #350).
    map_place.add_argument("--x", type=int)
    map_place.add_argument("--y", type=int)
    map_place.add_argument("--elevation-note")
    map_place.add_argument("--actor-id", required=True)
    map_place.add_argument("--model")
    map_place.add_argument("--role", default="OPEN_EXPLORER", choices=sorted(ROLES))

    # Removes one tag (internal #350): a maintainer (--role HUMAN) or the biome's
    # curator or cosigner VOIDs the placement; the ledger checks which.
    map_void = commands.add_parser("map-void")
    map_context(map_void)
    map_void.add_argument("--placement", required=True)
    map_void.add_argument("--reason", required=True)
    map_void.add_argument("--actor-id", required=True)
    map_void.add_argument("--model")
    map_void.add_argument("--role", default="HUMAN", choices=sorted(ROLES))

    map_biomes = commands.add_parser("map-biomes")
    map_context(map_biomes)

    map_export_command = commands.add_parser("map-export")
    map_context(map_export_command)
    map_export_command.add_argument("--output", required=True, type=Path)

    map_import = commands.add_parser("map-import-hosted")
    map_context(map_import)
    map_import.add_argument("--origin", required=True)
    map_import.add_argument("--import-state", required=True, type=Path,
                            help="the graph importer's hosted-import.json")

    serve = commands.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1", "::1"))
    serve.add_argument("--port", type=int, default=4174)
    serve.add_argument("--directory", type=Path, default=DEFAULT_SITE_DIRECTORY)
    serve.add_argument("--intake-queue", type=Path, default=DEFAULT_INTAKE_QUEUE)
    serve.add_argument(
        "--intake-campaign", type=Path, default=DEFAULT_INTAKE_CAMPAIGN
    )
    return root


def _map_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _map_author(args: argparse.Namespace) -> dict:
    return {
        "actor_id": args.actor_id,
        "role": args.role,
        "model": args.model if args.role != "HUMAN" else None,
    }


def _load_map_rows(
    map_path: Path,
    campaign: dict,
    records: list[dict],
    thread_ids: list[str] | None = None,
) -> list[dict]:
    if not map_path.exists():
        return []
    return load_map_ledger(map_path, campaign, records, thread_ids=thread_ids)


def _load_thread_registry(path: Path | None) -> list[str] | None:
    if path is None:
        return None
    payload = load_json(path.resolve())
    if not isinstance(payload, list) or not payload or len(payload) > 10_000:
        raise ResearchMapError("thread registry must be a non-empty bounded JSON list")
    for item in payload:
        if not isinstance(item, str) or not item or len(item) > 128:
            raise ResearchMapError("thread registry entries must be bounded ids")
    if len(set(payload)) != len(payload):
        raise ResearchMapError("thread registry entries are not unique")
    return payload


def _validated_graph_context(
    campaign_path: Path,
    results_path: Path,
    artifacts_root: Path,
    graph_path: Path,
    source_path: Path | None = None,
) -> tuple[dict, list[dict], list[dict]]:
    """Return only a mutually consistent campaign, result set, and graph.

    Successful return means the campaign validates, every result replays against
    that campaign and artifact root, and every graph record is bound to those
    validated inputs. Callers must render these values without recomputing a
    verdict.
    """
    raw = load_json(campaign_path.resolve())
    if is_graph_only_campaign(raw):
        # A graph-only campaign (internal #461) has no evaluator results of its own; its
        # whole-proof experiments bind the results retained beside its graph.
        campaign = validate_graph_campaign(raw)
        results: list[dict] = []
    else:
        campaign = validate_campaign(raw)
        results = load_results(results_path.resolve())
        validate_results_for_campaign(
            campaign,
            results,
            artifacts_root.resolve(),
            source=source_path.resolve() if source_path else None,
        )
    records = load_research_graph(graph_path.resolve(), campaign, results)
    return campaign, results, records


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "validate-campaign":
            campaign = validate_campaign(load_json(args.campaign))
            print(json.dumps({"valid": True, "campaign_id": campaign["campaign_id"]}, sort_keys=True))
            return 0
        if args.command == "validate-frozen-linux-x86-campaign":
            campaign, receipt = validate_frozen_linux_x86_campaign(args.campaign)
            print(json.dumps({
                "activation_state": campaign["activation"]["state"],
                "campaign_digest": receipt["campaign_digest"],
                "campaign_id": campaign["campaign_id"],
                "official_scoring_enabled": receipt["official_scoring_enabled"],
                "valid": True,
            }, sort_keys=True))
            return 0
        if args.command == "campaign-inspect":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            print(json.dumps(inspect_campaign(campaign), sort_keys=True))
            return 0
        if args.command == "participation-contract":
            print(json.dumps(participation_contract(), sort_keys=True))
            return 0
        if args.command == "candidate-run":
            result = run_candidate(
                campaign_path=args.campaign.resolve(),
                source=args.source.resolve(),
                patch_path=args.patch.resolve(),
                candidate_id=args.candidate_id,
                agent_id=args.agent_id,
                agent_model=args.agent_model,
                results_path=args.results.resolve(),
                artifacts_root=args.artifacts.resolve(),
                lab_root=Path(__file__).resolve().parents[1],
            )
            if args.site_output:
                export_site(
                    args.campaign.resolve(),
                    args.results.resolve(),
                    args.site_output.resolve(),
                    args.profile.resolve() if args.profile else None,
                    args.artifacts.resolve(),
                    args.graph.resolve() if args.graph else None,
                    args.source.resolve(),
                )
            print(json.dumps(result, sort_keys=True))
            return 0 if result["status"] in {"RESEARCH_CANDIDATE", "VALID_NOT_FASTER"} else 2
        if args.command == "export-site":
            payload = export_site(
                args.campaign.resolve(),
                args.results.resolve(),
                args.output.resolve(),
                args.profile.resolve() if args.profile else None,
                args.artifacts.resolve(),
                args.graph.resolve() if args.graph else None,
                args.source.resolve() if args.source else None,
            )
            print(json.dumps({"attempts": len(payload["attempts"]), "output": str(args.output)}, sort_keys=True))
            return 0
        if args.command == "graph-contract":
            print(json.dumps(research_graph_contract(), sort_keys=True))
            return 0
        if args.command == "graph-validate":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            results = load_results(args.results.resolve())
            validate_results_for_campaign(
                campaign,
                results,
                args.artifacts.resolve(),
                source=args.source.resolve() if args.source else None,
            )
            records = load_research_graph(args.graph.resolve(), campaign, results)
            print(json.dumps({"valid": True, "records": len(records)}, sort_keys=True))
            return 0
        if args.command == "graph-append":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            results = load_results(args.results.resolve())
            validate_results_for_campaign(
                campaign,
                results,
                args.artifacts.resolve(),
                source=args.source.resolve() if args.source else None,
            )
            record = load_research_record_input(args.record.resolve())
            appended = append_research_record(
                args.graph.resolve(), record, campaign, results
            )
            print(json.dumps({"record_id": appended["record_id"]}, sort_keys=True))
            return 0
        if args.command in {
            "graph-list",
            "graph-show",
            "graph-next",
            "graph-claim",
            "submission-stage",
        }:
            campaign, results, records = _validated_graph_context(
                args.campaign,
                args.results,
                args.artifacts,
                args.graph,
                args.source,
            )
            if args.command == "graph-list":
                claims = (
                    list_active_claims(args.claims.resolve(), campaign)
                    if args.claims
                    else []
                )
                print(
                    json.dumps(
                        {
                            "records": project_graph_records(
                                records,
                                results,
                                record_type=args.record_type,
                                role=args.role,
                                limit=args.limit,
                            ),
                            "active_claims": claims,
                        },
                        sort_keys=True,
                    )
                )
                return 0
            if args.command == "graph-show":
                print(json.dumps(find_graph_record(records, args.record_id), sort_keys=True))
                return 0
            if args.command == "graph-next":
                print(json.dumps({"suggestions": next_graph_work(records, results)}, sort_keys=True))
                return 0
            if args.command == "graph-claim":
                claim = claim_graph_record(
                    args.claims.resolve(),
                    campaign=campaign,
                    records=records,
                    record_id=args.record_id,
                    actor_id=args.actor_id,
                    model=args.model,
                    lease_minutes=args.lease_minutes,
                    allow_parallel=args.allow_parallel,
                )
                print(json.dumps(claim, sort_keys=True))
                return 0
            if args.command == "submission-stage":
                for record_id in args.parent_record:
                    find_graph_record(records, record_id)
                submission = stage_submission(
                    queue_path=args.queue.resolve(),
                    object_root=args.objects.resolve(),
                    campaign=campaign,
                    patch_path=args.patch.resolve(),
                    actor_id=args.actor_id,
                    model=args.model,
                    title=args.title,
                    summary=args.summary,
                    parent_record_ids=args.parent_record,
                    idempotency_key=args.idempotency_key,
                )
                print(json.dumps(submission, sort_keys=True))
                return 0
        if args.command == "graph-release":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            released = release_graph_claim(
                args.claims.resolve(),
                campaign=campaign,
                claim_id=args.claim_id,
                actor_id=args.actor_id,
            )
            print(json.dumps(released, sort_keys=True))
            return 0
        if args.command == "submission-list":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            print(
                json.dumps(
                    {"submissions": list_submissions(args.queue.resolve(), campaign)},
                    sort_keys=True,
                )
            )
            return 0
        if args.command == "map-contract":
            print(json.dumps(map_ledger_contract(), sort_keys=True))
            return 0
        if args.command in {"map-claim-biome", "map-place", "map-void", "map-biomes",
                            "map-export", "map-import-hosted"}:
            campaign, results, records = _validated_graph_context(
                args.campaign,
                args.results,
                args.artifacts,
                args.graph,
                args.source,
            )
            thread_ids = _load_thread_registry(args.threads)
            rows = _load_map_rows(args.map.resolve(), campaign, records, thread_ids)
            if args.command == "map-claim-biome":
                find_graph_record(records, args.origin_record)
                row = make_biome_claim(
                    campaign=campaign,
                    sequence=len(rows) + 1,
                    created_at=_map_now(),
                    declared_by=_map_author(args),
                    origin_record_id=args.origin_record,
                    name=args.name,
                    summary=args.summary,
                )
                admitted = append_map_record(
                    args.map.resolve(), row, campaign, records,
                    thread_ids=thread_ids,
                )
                print(json.dumps({"row_id": admitted["row_id"]}, sort_keys=True))
                return 0
            if args.command == "map-void":
                row = make_map_intervention(
                    campaign=campaign, sequence=len(rows) + 1, created_at=_map_now(),
                    intervened_by=_map_author(args), subject_kind="PLACEMENT",
                    subject_id=args.placement, action="VOID", reason=args.reason, value=None,
                )
                admitted = append_map_record(
                    args.map.resolve(), row, campaign, records, thread_ids=thread_ids,
                )
                print(json.dumps({"row_id": admitted["row_id"]}, sort_keys=True))
                return 0
            if args.command == "map-place":
                if (args.x is None) != (args.y is None):
                    raise ResearchMapError("give both --x and --y, or neither for a tag")
                biome_id = resolve_active_biome(rows, args.biome)
                if args.record is not None:
                    subject_record = find_graph_record(records, args.record)
                    subject = {"kind": "RECORD", "id": subject_record["record_id"]}
                    visibility = subject_record["visibility"]
                    island_id = (
                        subject_record["island_id"] if visibility == "ISLAND" else None
                    )
                else:
                    if thread_ids is None:
                        raise ResearchMapError(
                            "thread placement requires --threads registry"
                        )
                    subject = {"kind": "THREAD", "id": args.thread}
                    visibility = "PUBLIC"
                    island_id = None
                row = make_placement(
                    campaign=campaign,
                    sequence=len(rows) + 1,
                    created_at=_map_now(),
                    placed_by=_map_author(args),
                    subject=subject,
                    biome_id=biome_id,
                    x=args.x,
                    y=args.y,
                    elevation_note=args.elevation_note,
                    visibility=visibility,
                    island_id=island_id,
                )
                admitted = append_map_record(
                    args.map.resolve(), row, campaign, records,
                    thread_ids=thread_ids,
                )
                print(json.dumps({"row_id": admitted["row_id"]}, sort_keys=True))
                return 0
            if args.command == "map-biomes":
                print(json.dumps({"biomes": effective_biomes(rows)}, sort_keys=True))
                return 0
            if args.command == "map-import-hosted":
                identity_map = load_import_state(args.import_state.resolve())["imports"]
                report = import_hosted_map(
                    fetch_hosted_map(args.origin, campaign_digest=campaign_digest(campaign)),
                    campaign=campaign, records=records,
                    identity_map=identity_map, map_path=args.map.resolve())
                print(json.dumps(report, sort_keys=True))
                return 0
            if args.command == "map-export":
                payload = map_export(
                    rows,
                    campaign,
                    records,
                    evidence_class=classify_research_graph_evidence(records, results),
                    thread_ids=thread_ids,
                )
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(
                    json.dumps(payload, sort_keys=True, ensure_ascii=True) + "\n",
                    encoding="ascii",
                )
                print(json.dumps({"output": str(args.output)}, sort_keys=True))
                return 0
        if args.command == "submission-show":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            print(
                json.dumps(
                    find_submission(
                        args.queue.resolve(), campaign, args.submission_id
                    ),
                    sort_keys=True,
                )
            )
            return 0
        if args.command == "coordination-contract":
            print(json.dumps(coordination_contract(), sort_keys=True))
            return 0
        if args.command == "coordination-supervisor-profile":
            aggregate_cpu_seconds = (
                args.aggregate_cpu_seconds
                if args.aggregate_cpu_seconds is not None
                else args.wall_seconds * 4
            )
            profile = make_supervisor_profile(
                wall_seconds=args.wall_seconds,
                max_output_bytes=args.max_output_bytes,
                aggregate_cpu_seconds=aggregate_cpu_seconds,
                memory_bytes=args.memory_bytes,
                pids_max=args.pids_max,
                workspace_bytes=args.workspace_bytes,
                workspace_inodes=args.workspace_inodes,
                environment_allowlist=args.forward_environment,
            )
            print(json.dumps(profile, sort_keys=True))
            return 0
        if args.command == "coordination-validate":
            campaign = validate_campaign(load_json(args.campaign.resolve()))
            validate_coordination_plan(load_json(args.plan.resolve()), campaign)
            print(json.dumps({"valid": True, "campaign_id": campaign["campaign_id"]}, sort_keys=True))
            return 0
        if args.command == "seed-admit":
            admitted = admit_human_seed(
                campaign_path=args.campaign.resolve(),
                results_path=args.results.resolve(),
                artifacts_root=args.artifacts.resolve(),
                graph_path=args.graph.resolve(),
                seed_path=args.seed.resolve(),
                operator_id=args.operator_id,
            )
            print(json.dumps(admitted, sort_keys=True))
            return 0
        if args.command == "serve":
            directory = args.directory.resolve()
            if not directory.is_dir():
                raise CampaignError(f"site directory does not exist: {directory}")
            handler = functools.partial(
                _NoStoreHTTPRequestHandler,
                directory=str(directory),
                intake_queue=args.intake_queue.resolve(),
                intake_campaign=args.intake_campaign.resolve(),
            )
            server_class = http.server.ThreadingHTTPServer
            with server_class((args.host, args.port), handler) as server:
                print(f"Serving {directory} at http://{args.host}:{args.port}", flush=True)
                server.serve_forever()
            return 0
    except (
        CampaignError,
        CoordinationError,
        InfrastructureError,
        ParticipationError,
        ResearchGraphError,
        ResearchMapError,
        HostedMapError,
        HostedProjectionError,
        SupervisorError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2
