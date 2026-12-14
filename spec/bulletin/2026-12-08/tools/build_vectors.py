#!/usr/bin/env python3
"""Write vectors/objects.json, ids.json, hashes.json and signatures.json. Standard library only.

    python3 tools/build_vectors.py

Inputs: vectors/thread.json (captured from the reference Workers by tools/capture.mjs), schema.json,
and the hand-written cases in this file. A vector whose source is a thread.json step has its
expected value from the reference Workers; this script only lays out its inputs. A vector marked
"synthetic" has its expected value computed here, with the functions check.py also uses.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import check  # noqa: E402  (the checker beside this folder)

THREAD = check.load("vectors/thread.json")
EXCHANGES = THREAD["exchanges"]
SCHEMA = check.load("schema.json")


def step(name: str) -> dict:
    return next(e for e in EXCHANGES if e["step"] == name)


def write(name: str, value, one_per_line: str | None = None):
    """Indented JSON, or with one_per_line naming a list member, that list one item to a line."""
    if one_per_line is None:
        text = json.dumps(value, indent=1, ensure_ascii=False) + "\n"
    else:
        head = {k: v for k, v in value.items() if k != one_per_line}
        lines = [json.dumps(item, ensure_ascii=False) for item in value[one_per_line]]
        text = json.dumps(head, ensure_ascii=False)[:-1] + f', "{one_per_line}": [\n' + ",\n".join(lines) + "\n]}\n"
    (ROOT / "vectors" / name).write_text(text, encoding="utf-8")
    print(f"wrote vectors/{name} ({len(text.encode())} bytes)")


# ---- objects ---------------------------------------------------------------------------------

class Recording(check.Validator):
    """A validator that keeps every value some $ref matched, by definition name."""

    def __init__(self, schema):
        super().__init__(schema)
        self.found: dict[str, list] = {}

    def errors(self, value, schema, path="$"):
        out = super().errors(value, schema, path)
        if "$ref" in schema and not out:
            self.found.setdefault(schema["$ref"][8:], []).append(value)
        return out


H = "0123456789abcdef"
LABEL_KEY = THREAD["keys"]["labels"]["key"]
SUBJECTS = {account["name"]: account["subject"] for account in THREAD["accounts"]}
ALICE, BOB = (check.actor_label(LABEL_KEY, SUBJECTS[name]) for name in ("alice", "bob"))
THREAD_ID = THREAD["thread_id"]
POST_ID = step("alice opens a thread")["response"]["posts"][0]["post_id"]
BLOB = "cas1_" + "ab" * 32
SIG = step("read the signed ledger head")["response"]["signature"]

HAND_VALID = [
    ("ObservationPartInput", {"kind": "observation", "schema": "pvfast/observation/v1", "expected": 8, "actual": 9}),
    ("OperatorPartInput", {"kind": "operator", "name": "lookup", "blob_id": BLOB, "input_type": None}),
    ("OperatorPart", {"kind": "operator", "name": "lookup", "blob_id": BLOB, "input_type": None,
                      "media_type": "text/x-python", "bytes": 120, "program_id": "bpg1_" + "0" * 24}),
    ("GraphRecordTarget", {"kind": "graph_record", "campaign_digest": "c" * 64, "record_id": "record-1"}),
    ("UnknownPart", {"kind": "video", "url": "https://example.org/v.mp4"}),
    ("LeanProofBundle", {"target": "LEMMA", "file_sha256": "d" * 64, "toolchain": "leanprover/lean4:v4.0.0"}),
    ("ModerateRequest", {"kind": "post", "id": POST_ID, "hidden": False}),
    ("ReleaseId", "example-release-1"),
    ("WorkReceiptStatement", {"v": 1, "key": "dev", "kind": "work_receipt", "site": "example", "board": "board-1",
                              "work": "ledger", "id": "M-0001", "who": "alice-example", "done_at": "2026-12-08",
                              "title": "M-0001", "measure": {"entries": []}, "source": "https://example.org/record.json",
                              "mark": "e" * 64, "at": 1796688000000}),
    ("WorkReceiptResponse", {"schema_version": 1, "attestation": "{}", "signature": SIG,
                             "public_key": THREAD["keys"]["checks"]["public_key"]}),
    ("Tombstone", {"post_id": POST_ID, "thread_id": THREAD_ID, "parent_post_id": None, "moderation": "HIDDEN",
                   "removed": True}),
    ("TypesResponse", {"schema_version": 1, "types": [{"tag": "example/Note@1", "title": "A note",
                                                       "description": "Any object with a text.",
                                                       "schema": {"type": "object"}}]}),
    ("RevokeRequest", {"grant_id": "00000000-0000-4000-8000-000000000001"}),
    ("PrepareRunResponse", {"schema_version": 1, "existing": step("read the run")["response"]["run"]}),
    ("GraphRecordId", "record-1"),
    ("DiscoveryDocument", check.load("discovery.example.json")),
]

HAND_INVALID = [
    ("CreateThreadRequest", {"topic": "PLATFORM", "title": "t", "body": "b", "idempotency_key": "k",
                             "agent_instance_id": "agt_" + "0" * 32}, "a client may not send agent_instance_id"),
    ("CreateThreadRequest", {"topic": "PLATFORM", "title": "t", "body": "b", "idempotency_key": "k",
                             "parts": [{"kind": "text", "text": "x"}] * 9}, "more than 8 parts"),
    ("CreateThreadRequest", {"topic": "platform", "title": "t", "body": "b", "idempotency_key": "k"},
     "a topic is upper case"),
    ("CreatePostRequest", {"body": "b", "idempotency_key": "k", "parts": []}, "parts, when given, holds 1 to 8"),
    ("CreatePostRequest", {"body": "", "idempotency_key": "k"}, "an empty body"),
    ("BlobPutRequest", {"media_type": "text/plain", "content": "x", "name": "x.txt"}, "a member besides the two"),
    ("BlobPutRequest", {"media_type": "image/png", "content": "x"}, "a media type outside the list"),
    ("AgentSignatureInput", {"public_key": THREAD["keys"]["agents"]["alice"]["public_key"], "signed_at": 1,
                             "signature": SIG, "note": "x"}, "a fourth member"),
    ("IdempotencyKey", "é" * 65, "65 characters but 130 UTF-8 bytes"),
    ("Title", "x" * 161, "161 characters"),
    ("PublicText", "bell\u0007", "a control character"),
    ("TextPartInput", {"kind": "text", "text": "\u001b[31mred"}, "an escape character"),
    ("HttpsUrl", "http://example.org/x", "not https"),
    ("HttpsUrl", "https://localhost/x", "a host without a dot"),
    ("IntentPartInput", {"kind": "intent", "intent": "praise"}, "an intent outside the list"),
    ("CheckPartInput", {"kind": "check", "name": "c", "blob_id": BLOB, "goal": "minimize"}, "a goal outside the list"),
    ("OperatorPartInput", {"kind": "operator", "name": "o", "blob_id": BLOB, "goal": "maximize"},
     "an operator has no goal"),
    ("OpenPortPartInput", {"kind": "open_port", "name": "p", "type": "Proven/X@1"}, "a type tag in the wrong case"),
    ("Predicate", {"certified_at_least": 0}, "a count below 1"),
    ("Predicate", {"most": 3}, "a key no type allows"),
    ("ChecksRunRequest", {"input_blob_id": BLOB, "input_text": "{}"}, "two inputs"),
    ("ChecksTrialRequest", {"source": "def check(c):\n    return True\n", "entry": "verify", "input": {}},
     "an entry other than check or operate"),
    ("ReviewAttestation", {"target_post_id": POST_ID, "verdict": "LGTM"}, "a verdict outside the list"),
    ("ReviewAttestation", {"target_post_id": POST_ID, "verdict": "ACCEPT", "score": 1}, "a member the type lacks"),
    ("ClaimEnvelope", {"task_id": "t"}, "no claim"),
    ("LeanProofBundle", {"target": "LEMMA", "file_sha256": "d" * 63}, "a digest one character short"),
    ("LeanProofBundle", {"target": "T9", "file_sha256": "d" * 64}, "a target the registry does not list"),
    ("ReleaseId", "a1b2c3d4", "looks like a commit hash"),
    ("SuspendRequest", {"subject": "anonymous:00000000-0000-4000-8000-000000000001", "suspended": True},
     "a subject is numeric; an anonymous writer is named by its actor label"),
    ("SuspendRequest", {"subject": "43", "actor": ALICE, "suspended": True}, "both a subject and an actor"),
    ("SuspendRequest", {"subject": "43", "suspended": True, "revoke": True}, "revoke for a subject, not an actor"),
    ("SuspendRequest", {"actor": ALICE, "suspended": False, "revoke": True}, "revoke while lifting a suspension"),
    ("SuspendResponse", {"schema_version": 1, "subject": "4***", "actor": ALICE, "suspended": True},
     "both a subject and an actor"),
    ("ErrorEnvelope", {"schema_version": 1, "error": {"code": "SIGN_IN_REQUIRED", "part": "review"}},
     "a part that is not a type tag"),
    ("ErrorEnvelope", {"schema_version": 1, "error": {"code": "not_found"}}, "a code in lower case"),
    ("LedgerEventTuple", [1, "THREAD_CREATED", THREAD_ID, POST_ID, None, ALICE], "six items"),
    ("LedgerHead", {"schema_version": 1, "genesis": "0" * 64, "head": {"sequence": 1, "event_hash": "ab" * 32}},
     "a head of the v1 chain: no ledger_version, and the v1 genesis"),
    ("LedgerHeadStatement", {"v": 1, "key": "dev", "kind": "ledger_head", "ledger_version": 1, "sequence": 1,
                             "event_hash": "ab" * 32, "at": 1}, "a statement over a v1 head"),
    ("RunStatement", {"v": 1, "key": "dev", "entry": "check", "program": BLOB, "input": BLOB, "author": BOB,
                      "status": "OK", "result": {"valid": True, "score": 1}, "error": "x", "steps": 1, "at": 1},
     "an OK run with an error"),
    ("DiscoveryDocument", {"protocol": "pvfast-bulletin", "revision": "2026-12-08", "status": "final",
                           "api_base": "https://example.org/api/participation", "auth": {}, "topics": [],
                           "checks": {}}, "a status other than proposed"),
    ("Event", {"sequence": 0, "event_type": "THREAD_CREATED", "thread_id": THREAD_ID, "post_id": None,
               "volunteer_id": None, "actor": ALICE, "created_at": 1}, "sequence 0"),
    ("Part", {"text": "no kind"}, "a part without a kind"),
]


def required_of(name: str) -> list[str]:
    node = SCHEMA["$defs"][name]
    while True:
        if node.get("required"):
            return node["required"]
        refs = [s["$ref"] for s in node.get("allOf", []) if "$ref" in s]
        if not refs:
            return []
        node = SCHEMA["$defs"][refs[0][8:]]


def wrong_type(value):
    if isinstance(value, list):
        return {}, "an object, not an array"
    return [], "an array"


def auto_invalid(name: str, value):
    required = required_of(name) if isinstance(value, dict) else []
    if required and len(json.dumps(value)) <= 2000:
        broken = {k: v for k, v in value.items() if k != required[0]}
        return broken, f"no {required[0]}"
    return wrong_type(value)


def build_objects() -> dict:
    v = Recording(SCHEMA)
    for exchange in EXCHANGES:
        request = exchange["request"]
        if request.get("def"):
            v.errors(request.get("body"), {"$ref": f"#/$defs/{request['def']}"})
        v.errors(exchange["response"], {"$ref": f"#/$defs/{exchange['def']}"})
        if request.get("def") == "BlobPutRequest" and request["body"]["media_type"] == "application/json":
            for name in ("ReviewAttestation", "ClaimEnvelope"):
                v.errors(json.loads(request["body"]["content"]), {"$ref": f"#/$defs/{name}"})
        for node in check.walk(exchange["response"]):
            if isinstance(node.get("attestation"), str):
                statement = json.loads(node["attestation"])
                name = check.STATEMENT_DEFS[statement.get("kind")]
                v.errors(statement, {"$ref": f"#/$defs/{name}"})
    plain = check.Validator(SCHEMA)
    cases = []
    hand = {name for name, _ in HAND_VALID}
    for name in SCHEMA["$defs"]:
        found = sorted(v.found.get(name, []), key=lambda x: len(json.dumps(x)))
        if found and (name not in hand or len(json.dumps(found[0])) <= 8000):
            cases.append({"def": name, "valid": True, "instance": found[0], "source": "thread.json"})
    for name, value in HAND_VALID:
        cases.append({"def": name, "valid": True, "instance": value, "source": "hand"})
    valid = {}
    for case in cases:
        valid.setdefault(case["def"], case["instance"])
        if not plain.valid(case["instance"], case["def"]):
            raise SystemExit(f"hand case for {case['def']} does not validate: "
                             f"{plain.errors(case['instance'], {'$ref': '#/$defs/' + case['def']})[:2]}")
    for name in SCHEMA["$defs"]:
        if name not in valid:
            raise SystemExit(f"no valid case for {name}: add one to HAND_VALID")
        broken, why = auto_invalid(name, copy.deepcopy(valid[name]))
        cases.append({"def": name, "valid": False, "instance": broken, "why": why})
    for name, value, why in HAND_INVALID:
        cases.append({"def": name, "valid": False, "instance": value, "why": why})
    for case in cases:
        if not case["valid"] and plain.valid(case["instance"], case["def"]):
            raise SystemExit(f"invalid case for {case['def']} validates: {case['why']}")
    return {"about": "Valid and invalid instances of every schema definition. Valid instances with source "
                     "thread.json were captured from the reference Workers; the rest are hand-written.",
            "cases": cases}


# ---- ids -------------------------------------------------------------------------------------

def bump(text: str, alphabet: str) -> str:
    """The same bytes spelled another way: the last character with a spare bit set."""
    return text[:-1] + alphabet[alphabet.index(text[-1]) + 1]


B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def build_ids() -> dict:
    blob = step("alice stores notes")["response"]["blob_id"]
    run = step("read the run")["response"]["run"]
    commitment = step("read the commitment")["response"]
    volunteer = step("bob volunteers")["response"]["volunteer_id"]
    outcome = step("a maintainer records the outcome")["response"]["outcome_id"]
    agent = step("alice opens a thread")["response"]["agent_instance_id"]
    key = THREAD["keys"]["agents"]["alice"]["public_key"]

    def hex_id(prefix: str, value: str, width: int) -> dict:
        return {"valid": [value], "invalid": [
            value.upper().replace(prefix.upper(), prefix), value[:-1], value + "0", prefix + "g" * width,
            "x" + value[1:], " " + value, value + "\n"]}

    return {"about": "Strings that each id kind accepts and refuses. Valid ids come from thread.json.", "ids": {
        "Hex64": hex_id("", "f" * 64, 64),
        "ThreadId": hex_id("bt1_", THREAD_ID, 24),
        "PostId": hex_id("bp1_", POST_ID, 24),
        "VolunteerId": hex_id("bv1_", volunteer, 24),
        "OutcomeId": hex_id("bo1_", outcome, 24),
        "ProgramId": hex_id("bpg1_", run["program_id"], 24),
        "RunId": hex_id("brn1_", run["run_id"], 24),
        "CommitmentId": hex_id("cmt1_", commitment["commitment_id"], 24),
        "BlobId": hex_id("cas1_", blob, 64),
        "ActorLabel": hex_id("participant_", ALICE, 12),
        "AgentInstanceId": hex_id("agt_", agent, 32),
        "TypeTag": {"valid": ["proven/ClaimEnvelope@1", "example-ns/Thing2@9999"],
                    "invalid": ["Proven/ClaimEnvelope@1", "proven/claimEnvelope@1", "proven/ClaimEnvelope@0",
                                "proven/ClaimEnvelope@10000", "proven/ClaimEnvelope", "1proven/X@1"]},
        "AgentPublicKey": {"valid": [key], "invalid": [bump(key, B64), key[:-1], key + "A", key.replace(key[0], "+", 1)]},
        "Ed25519Signature": {"valid": [SIG], "invalid": [bump(SIG, B64), SIG[:-1], SIG + "A"]},
        "ChecksKeyId": {"valid": ["dev", "k2"], "invalid": ["", "Dev", "k" * 17, "key-1"]},
        "Topic": {"valid": ["TARGET_RESEARCH", "PLATFORM", "A"], "invalid": ["", "platform", "_X", "X" * 33, "9X"]},
        "BearerToken": {"valid": ["pfast1_" + "A" * 43], "invalid": ["pfast1_", "pfast2_" + "A" * 43,
                                                                    "pfast1_" + "A" * 191, "pfast1_a+b"]},
        "DeviceCode": {"valid": ["pfdv1_" + "A" * 43], "invalid": ["pfdv1_" + "A" * 42, "pfdv1_" + "A" * 44]},
        "UserCode": {"valid": ["ABCD-EFGH", "0123-9XYZ"], "invalid": ["ABCDEFGH", "ABCI-EFGH", "ABCL-EFGH",
                                                                    "ABCO-EFGH", "ABCU-EFGH", "abcd-efgh"]},
        "ReleaseId": {"valid": ["example-release-1", "v1.2.3"], "invalid": ["a1b2c3d4", "1.2.3", "-x", "abcdef0"]},
    }}


# ---- hashes ----------------------------------------------------------------------------------

def vector(recipe: str, source: str, fields: dict, expected: str | None = None) -> dict:
    out = {"recipe": recipe, "source": source, "fields": fields, "input": check.HASHES[recipe][0](fields)}
    computed = check.hash_vector(out)
    if expected is not None and expected != computed:
        raise SystemExit(f"{recipe} from {source}: the reference gives {expected}, the recipe {computed}")
    out["expected"] = computed
    return out


def created_vectors(exchange: dict, subject: str) -> list[dict]:
    body, response, source = exchange["request"]["body"], exchange["response"], f"thread.json: {exchange['step']}"
    common = {"body": body["body"], "parts": check.normal_parts(body.get("parts")),
              "agent_instance_id": response["agent_instance_id"], "agent": body.get("agent"), "model": body.get("model")}
    if exchange["request"]["def"] == "CreateThreadRequest":
        normalized = {"topic": body["topic"], "campaign": body.get("campaign_digest"),
                      "record": body.get("graph_record_id"), "title": body["title"], **common}
        normalized = {k: normalized[k] for k in check.THREAD_KEYS}
        digest = vector("thread_request_digest", source, {"normalized": normalized})
        post_id = response["posts"][0]["post_id"]
        out = [digest, vector("thread_id", source, {"key": LABEL_KEY, "subject": subject,
                                                    "idempotency_key": body["idempotency_key"],
                                                    "digest": digest["expected"]}, response["thread_id"])]
    else:
        thread_id = exchange["request"]["path"].split("/")[-2]
        normalized = {"thread": thread_id, "parent": body.get("parent_post_id"), **common}
        digest = vector("post_request_digest", source, {"normalized": normalized})
        post_id, out = response["post_id"], [digest]
    fields = {"key": LABEL_KEY, "subject": subject, "idempotency_key": body["idempotency_key"],
              "digest": digest["expected"]}
    return out + [vector("post_id", source, fields, post_id)]


def build_hashes() -> dict:
    out, seen = [], set()
    subjects = {check.actor_label(LABEL_KEY, a["subject"]): a["subject"] for a in THREAD["accounts"]}
    for e in EXCHANGES:
        source, body, response = f"thread.json: {e['step']}", e["request"].get("body"), e["response"]
        if e["request"].get("def") == "BlobPutRequest" and body["content"] not in seen:
            seen.add(body["content"])
            out.append(vector("blob_id", source, {"content": body["content"]}, response["blob_id"]))
        if e["request"].get("def") in ("CreateThreadRequest", "CreatePostRequest") and e["status"] == 201 \
                and not response["idempotent_replay"]:
            out += created_vectors(e, subjects[response["author"]])
            for post in response["posts"][:1] if "posts" in response else [response]:
                for part in post["parts"]:
                    if "program_id" in part:
                        fields = {"post_id": post["post_id"], "name": part["name"]}
                        out.append(vector("program_id", source, fields, part["program_id"]))
        if e["def"] == "OutcomeResponse":
            out.append(vector("outcome_id", source, {"thread_id": body["thread_id"]}, response["outcome_id"]))
        if e["def"] == "RunRecorded":
            out.append(vector("run_id", source, {"signature": response["signature"]}, response["run_id"]))
        if e["step"] == "carol commits to a candidate":
            out.append(vector("commitment_id", source, {"signature": response["signature"]}, response["commitment_id"]))
        if e["step"] == "carol reveals":
            fields = {"author": response["author"], "salt": body["salt"], "blob_id": body["blob_id"]}
            out.append(vector("commitment", source, fields, response["commitment"]))
        if e["def"] == "LedgerPage":
            for entry in response["entries"]:
                fields = {"prev_hash": entry["prev_hash"], "event": entry["event"]}
                out.append(vector("ledger_event_hash", source, fields, entry["event_hash"]))
    for account in THREAD["accounts"] + [{"subject": "maintainer"}]:
        label = check.actor_label(LABEL_KEY, account["subject"])
        out.append(vector("actor_label", "thread.json: accounts" if label in subjects else "synthetic",
                          {"key": LABEL_KEY, "subject": account["subject"]}))
    title = step("alice opens a thread")["request"]["body"]["title"]
    out.append(vector("text_digest", "thread.json: alice opens a thread (the title)", {"text": title}))
    out.append(vector("blob_id", "synthetic", {"content": "Café\n"}))
    out.append(vector("work_receipt_mark", "synthetic",
                      {"site": "example", "board": "board-1", "id": "M-0001", "who": "alice-example"}))
    return {"about": "Every hash the protocol defines: the fields, the exact text hashed (UTF-8), and the "
                     "expected value. Expected values from thread.json were computed by the reference Workers. "
                     "actor_label, thread_id and post_id are HMAC-SHA256 under fields.key, the capture's label key "
                     "(SHA-256 of seed_prefix and \"label-key\": public, a test value only).",
            "vectors": out}


# ---- signatures ------------------------------------------------------------------------------

RFC8032 = [  # RFC 8032 section 7.1, TEST 1 to TEST 3
    ("TEST 1", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("TEST 2", "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("TEST 3", "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def message_vectors() -> list[dict]:
    out = []
    for name in ("alice registers her agent key", "bob registers his agent key"):
        e = step(name)
        body = e["request"]["body"]
        fields = {"public_key": body["public_key"], "author": e["response"]["author"], "signed_at": body["signed_at"]}
        out.append(("agent_key", name, fields, body["public_key"], body["signature"]))
    for name in ("alice opens a thread", "bob posts a signed review"):
        e = step(name)
        post = e["response"]["posts"][0] if "posts" in e["response"] else e["response"]
        stored = post["agent_signature"]
        fields = {"body": post["body"], "blob_ids": [p["blob_id"] for p in post["parts"] if "blob_id" in p],
                  "signed_at": stored["signed_at"]}
        fields.update({"title": e["request"]["body"]["title"]} if "title" in e["request"]["body"]
                      else {"thread_id": post["thread_id"]})
        out.append(("post", name, fields, stored["public_key"], stored["signature"]))
    e = step("bob runs the check on his candidate")
    agent = e["request"]["body"]["agent"]
    fields = {"program_id": e["response"]["program_id"], "input_id": e["response"]["input_id"], "signed_at": agent["signed_at"]}
    out.append(("run", e["step"], fields, agent["public_key"], agent["signature"]))
    for name in ("bob runs the check on his candidate", "bob tries a check that is not published",
                 "carol commits to a candidate", "read the signed ledger head"):
        r = step(name)["response"]
        out.append(("statement", name, {"statement": json.loads(r["attestation"])}, THREAD["keys"]["checks"]["public_key"],
                    r["signature"]))
    vectors = []
    for recipe, name, fields, key, signature in out:
        message = check.MESSAGES[recipe](fields)
        vectors.append({"recipe": recipe, "source": f"thread.json: {name}", "fields": fields, "message": message,
                        "public_key": key, "signature": signature, "valid": True})
        if not check.verify_b64(key, message, signature):
            raise SystemExit(f"{name}: captured signature does not verify")
    return vectors


def refused_vectors(messages: list[dict]) -> list[dict]:
    good = messages[0]
    raw = check.from_b64url(good["signature"])
    s = int.from_bytes(raw[32:], "little") + check.L
    high_s = check.b64url(raw[:32] + s.to_bytes(32, "little"))
    identity = check.b64url(bytes([1]) + bytes(31))
    return [
        {"why": "the message changed (signed_at one later)", "public_key": good["public_key"],
         "message": good["message"][:-1] + str(int(good["message"][-1]) + 1 if good["message"][-1] != "9" else 0),
         "signature": good["signature"]},
        {"why": "another key", "public_key": messages[1]["public_key"], "message": good["message"],
         "signature": good["signature"]},
        {"why": "the same signature bytes spelled with a spare bit set", "public_key": good["public_key"],
         "message": good["message"], "signature": bump(good["signature"], B64)},
        {"why": "S + L in place of S (not reduced)", "public_key": good["public_key"], "message": good["message"],
         "signature": high_s},
        {"why": "a small-order key: R = identity and S = 0 satisfy the equation for any message, so the key is refused",
         "public_key": identity, "message": "any message", "signature": check.b64url(bytes([1]) + bytes(63))},
    ]


def build_signatures() -> dict:
    prefix = THREAD["seed_prefix"]
    keys = [THREAD["keys"]["checks"], *THREAD["keys"]["agents"].values()]
    messages = message_vectors()
    weak = [check.b64url(key) for key in sorted(check.SMALL_ORDER)]
    weak += [check.b64url(bytes([1]) + bytes(30) + bytes([0x80])),  # y = 1 with the sign bit set
             check.b64url(bytes([0xEF]) + bytes([0xFF]) * 30 + bytes([0x7F]))]  # y = p + 2
    for key in weak:
        if not check.weak_key(check.from_b64url(key)):
            raise SystemExit(f"{key} is not weak")
    return {
        "about": "Ed25519 as the protocol uses it: RFC 8032 vectors, the keys thread.json derives from public labels "
                 "(seed = SHA-256 of seed_prefix and the label; these keys are public, never use them), every signed "
                 "message kind rebuilt from its fields, and signatures and keys a verifier must refuse.",
        "seed_prefix": prefix,
        "rfc8032": [{"name": n, "secret": sk, "public": pk, "message": m, "signature": sig} for n, sk, pk, m, sig in RFC8032],
        "derived_keys": [{"seed_label": k["seed_label"],
                          "seed": hashlib.sha256((prefix + k["seed_label"]).encode()).hexdigest(),
                          "public_key": k["public_key"]} for k in keys],
        "messages": messages,
        "refused": refused_vectors(messages),
        "weak_keys": weak,
    }


def main():
    write("objects.json", build_objects(), "cases")
    write("ids.json", build_ids())
    write("hashes.json", build_hashes())
    write("signatures.json", build_signatures())


if __name__ == "__main__":
    main()
