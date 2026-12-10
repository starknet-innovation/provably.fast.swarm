#!/usr/bin/env python3
"""Check the bulletin spec, revision 2026-12-08, against itself. Standard library only.

    python3 check.py                 run every check; exit 0 only when all of them pass
    python3 check.py --source DIR    also check that every file:line TRACE.md cites exists in DIR

What it checks:

  schema      schema.json uses only the keywords the validator below implements.
  objects     vectors/objects.json: valid cases validate, invalid cases fail, and every $defs
              entry has at least one of each.
  ids         vectors/ids.json: each valid id matches its definition and each invalid one fails.
  hashes      vectors/hashes.json: each input is rebuilt from its fields by its recipe, and its
              SHA-256 (HMAC-SHA256 under the vector's key, for a keyed recipe) gives the expected
              value.
  signatures  vectors/signatures.json: RFC 8032 vectors, keys derived from labels, signed
              messages rebuilt and verified, and refused keys and signatures. The vectors must
              cover every message recipe with a valid signature, every refusal class and every
              weak-key case.
  thread      vectors/thread.json: every request and response validates against its definition,
              and every id, label, digest, signature and ledger hash in it recomputes.
  docs        every ```json def=Name block in protocol.md and discovery.md validates (or fails, if
              the block says invalid), discovery.example.json validates, and every $defs entry is
              used by some block.
  trace       protocol.md and TRACE.md name the same statement ids.

The validator implements this subset of JSON Schema draft 2020-12, and nothing else:
$ref (to "#/$defs/..." only), type, enum, const, properties, required, additionalProperties,
items, prefixItems, minItems, maxItems, minLength, maxLength (in code points), pattern
(ECMA-262 syntax limited to what Python's re reads the same way; a final $ matches only at the
end), minimum, maximum, exclusiveMinimum, anyOf, oneOf, allOf, not, and one keyword of its own,
x-maxUtf8Bytes (the most bytes a string may take in UTF-8). $schema, $id, title and description
are annotations. Any other keyword in schema.json is an error.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---- JSON Schema subset ----------------------------------------------------------------------

KEYWORDS = {"$ref", "type", "enum", "const", "properties", "required", "additionalProperties",
            "items", "prefixItems", "minItems", "maxItems", "minLength", "maxLength", "pattern",
            "minimum", "maximum", "exclusiveMinimum", "anyOf", "oneOf", "allOf", "not",
            "x-maxUtf8Bytes"}
ANNOTATIONS = {"$schema", "$id", "title", "description", "$defs"}


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def json_equal(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if is_number(a) and is_number(b):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    return type(a) is type(b) and a == b


TYPES = {
    "null": lambda v: v is None,
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "number": is_number,
    "integer": lambda v: (isinstance(v, int) and not isinstance(v, bool))
    or (isinstance(v, float) and v.is_integer()),
}


class Validator:
    """Validates instances against the $defs of one schema. `seen` collects every definition a
    $ref matched, at any depth, so a caller can tell which definitions some example exercised."""

    def __init__(self, schema: dict):
        self.defs = schema["$defs"]
        self.seen: set[str] = set()
        self._patterns: dict[str, re.Pattern] = {}

    def unknown_keywords(self) -> list[str]:
        found = []

        def walk(node, path):
            if not isinstance(node, dict):
                found.append(f"{path}: a schema must be an object")
                return
            for key, value in node.items():
                if key not in KEYWORDS and key not in ANNOTATIONS:
                    found.append(f"{path}: {key}")
                if key == "properties":
                    for name, sub in value.items():
                        walk(sub, f"{path}/properties/{name}")
                elif key in ("items", "not") or (key == "additionalProperties" and isinstance(value, dict)):
                    walk(value, f"{path}/{key}")
                elif key in ("anyOf", "oneOf", "allOf", "prefixItems"):
                    for index, sub in enumerate(value):
                        walk(sub, f"{path}/{key}/{index}")
                elif key == "$ref" and not (value.startswith("#/$defs/") and value[8:] in self.defs):
                    found.append(f"{path}: $ref {value} names no definition")

        for name, node in self.defs.items():
            walk(node, f"#/$defs/{name}")
        return found

    def pattern(self, source: str) -> re.Pattern:
        if source not in self._patterns:
            translated = source[:-1] + r"\Z" if source.endswith("$") and not source.endswith("\\$") else source
            self._patterns[source] = re.compile(translated)
        return self._patterns[source]

    def valid(self, instance, name: str) -> bool:
        return not self.errors(instance, {"$ref": f"#/$defs/{name}"})

    def errors(self, value, schema: dict, path: str = "$") -> list[str]:
        out: list[str] = []
        if "$ref" in schema:
            name = schema["$ref"][len("#/$defs/"):]
            found = self.errors(value, self.defs[name], path)
            if not found:
                self.seen.add(name)
            out += found
        if "type" in schema:
            types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(TYPES[t](value) for t in types):
                return out + [f"{path}: not of type {'/'.join(types)}"]
        if "const" in schema and not json_equal(value, schema["const"]):
            out.append(f"{path}: is not {json.dumps(schema['const'])}")
        if "enum" in schema and not any(json_equal(value, option) for option in schema["enum"]):
            out.append(f"{path}: not one of {json.dumps(schema['enum'])}")
        if isinstance(value, str):
            out += self._string(value, schema, path)
        if is_number(value):
            out += self._number(value, schema, path)
        if isinstance(value, list):
            out += self._array(value, schema, path)
        if isinstance(value, dict):
            out += self._object(value, schema, path)
        out += self._combinators(value, schema, path)
        return out

    def _string(self, value: str, schema: dict, path: str) -> list[str]:
        out = []
        if "minLength" in schema and len(value) < schema["minLength"]:
            out.append(f"{path}: shorter than {schema['minLength']} characters")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            out.append(f"{path}: longer than {schema['maxLength']} characters")
        if "x-maxUtf8Bytes" in schema and len(value.encode("utf-8", "surrogatepass")) > schema["x-maxUtf8Bytes"]:
            out.append(f"{path}: more than {schema['x-maxUtf8Bytes']} UTF-8 bytes")
        if "pattern" in schema and not self.pattern(schema["pattern"]).search(value):
            out.append(f"{path}: does not match {schema['pattern']}")
        return out

    @staticmethod
    def _number(value, schema: dict, path: str) -> list[str]:
        out = []
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{path}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{path}: above {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            out.append(f"{path}: not above {schema['exclusiveMinimum']}")
        return out

    def _array(self, value: list, schema: dict, path: str) -> list[str]:
        out = []
        if "minItems" in schema and len(value) < schema["minItems"]:
            out.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            out.append(f"{path}: more than {schema['maxItems']} items")
        prefix = schema.get("prefixItems", [])
        for index, item in enumerate(value):
            if index < len(prefix):
                out += self.errors(item, prefix[index], f"{path}[{index}]")
            elif "items" in schema:
                out += self.errors(item, schema["items"], f"{path}[{index}]")
        return out

    def _object(self, value: dict, schema: dict, path: str) -> list[str]:
        out = [f"{path}: missing {name}" for name in schema.get("required", []) if name not in value]
        properties = schema.get("properties", {})
        for name, item in value.items():
            if name in properties:
                out += self.errors(item, properties[name], f"{path}.{name}")
            elif schema.get("additionalProperties") is False:
                out.append(f"{path}: {name} is not allowed")
            elif isinstance(schema.get("additionalProperties"), dict):
                out += self.errors(item, schema["additionalProperties"], f"{path}.{name}")
        return out

    def _combinators(self, value, schema: dict, path: str) -> list[str]:
        out = []
        for sub in schema.get("allOf", []):
            out += self.errors(value, sub, path)
        if "anyOf" in schema and not any(not self.errors(value, sub, path) for sub in schema["anyOf"]):
            out.append(f"{path}: matches none of anyOf")
        if "oneOf" in schema:
            matched = sum(1 for sub in schema["oneOf"] if not self.errors(value, sub, path))
            if matched != 1:
                out.append(f"{path}: matches {matched} of oneOf, not exactly one")
        if "not" in schema and not self.errors(value, schema["not"], path):
            out.append(f"{path}: matches a schema it must not")
        return out


# ---- JSON text as the reference Workers write it ---------------------------------------------

def js_string(text: str) -> str:
    """A string as ECMAScript's JSON.stringify writes it."""
    out = ['"']
    short = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    for char in text:
        code = ord(char)
        if char in short:
            out.append(short[char])
        elif code < 0x20 or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def js_number(value) -> str:
    """A number as ECMAScript's Number::toString writes it (shortest round-trip digits)."""
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        return "null"
    if value == 0:
        return "0"
    if value < 0:
        return "-" + js_number(-value)
    mantissa, _, exponent = repr(value).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    s = digits.rstrip("0")
    k = len(s)
    n = int(exponent or 0) - len(fraction) + (len(digits) - k) + k
    if k <= n <= 21:
        return s + "0" * (n - k)
    if 0 < n <= 21:
        return s[:n] + "." + s[n:]
    if -6 < n <= 0:
        return "0." + "0" * -n + s
    e = n - 1
    sign = "+" if e >= 0 else "-"
    return (s if k == 1 else s[0] + "." + s[1:]) + "e" + sign + str(abs(e))


def js_json(value) -> str:
    """JSON.stringify(value) with no indentation: members in their order, no spaces."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if is_number(value):
        return js_number(value)
    if isinstance(value, str):
        return js_string(value)
    if isinstance(value, list):
        return "[" + ",".join(js_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(js_string(k) + ":" + js_json(v) for k, v in value.items()) + "}"
    raise TypeError(f"not JSON: {value!r}")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def keyed_hex(key: str, text: str) -> str:
    """HMAC-SHA256 of the text under the label key (64 hex characters), as hex."""
    return hmac.new(bytes.fromhex(key), text.encode("utf-8"), hashlib.sha256).hexdigest()


# ---- Ed25519 (RFC 8032), cofactorless verification as WebCrypto does it ----------------------

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _recover_x(y: int, sign: int):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    return P - x if (x & 1) != sign else x


_BY = 4 * pow(5, P - 2, P) % P
_BX = _recover_x(_BY, 0)
BASE = (_BX, _BY, 1, _BX * _BY % P)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar: int, point):
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _compress(point) -> bytes:
    zi = pow(point[2], P - 2, P)
    x, y = point[0] * zi % P, point[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(data: bytes):
    y = int.from_bytes(data, "little")
    x = _recover_x(y & ((1 << 255) - 1), y >> 255)
    if x is None:
        return None
    y &= (1 << 255) - 1
    return (x, y, 1, x * y % P)


def _expand(seed: bytes):
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return scalar, digest[32:]


def ed25519_public(seed: bytes) -> bytes:
    return _compress(_mul(_expand(seed)[0], BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = _expand(seed)
    public = _compress(_mul(scalar, BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    encoded_r = _compress(_mul(r, BASE))
    h = int.from_bytes(hashlib.sha512(encoded_r + public + message).digest(), "little") % L
    return encoded_r + ((r + h * scalar) % L).to_bytes(32, "little")


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a, r = _decompress(public), _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L or _compress(r) != signature[:32]:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    left, right = _mul(s, BASE), _add(r, _mul(h, a))
    return (left[0] * right[2] - right[0] * left[2]) % P == 0 and (left[1] * right[2] - right[1] * left[2]) % P == 0


# The encodings of the points of small order with the sign bit cleared; the platform refuses
# these keys, and every key whose y (sign bit cleared) is not below p.
SMALL_ORDER = {bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
)}
PUBLIC_KEY = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\Z")
SIGNATURE = re.compile(r"[A-Za-z0-9_-]{85}[AQgw]\Z")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def from_b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def weak_key(raw: bytes) -> bool:
    cleared = raw[:31] + bytes([raw[31] & 0x7F])
    return int.from_bytes(cleared, "little") >= P or cleared in SMALL_ORDER


def verify_b64(public_key: str, message: str, signature: str) -> bool:
    """The platform's rule: canonical spellings, no weak key, then RFC 8032 verification."""
    if not PUBLIC_KEY.match(public_key) or not SIGNATURE.match(signature):
        return False
    raw = from_b64url(public_key)
    return not weak_key(raw) and ed25519_verify(raw, message.encode("utf-8"), from_b64url(signature))


# ---- recipes: how each hash input and each signed message is built ---------------------------

THREAD_KEYS = ["topic", "campaign", "record", "title", "body", "parts", "agent_instance_id", "agent", "model"]
POST_KEYS = ["thread", "parent", "body", "parts", "agent_instance_id", "agent", "model"]


def in_order(value: dict, keys: list[str]) -> dict:
    if list(value) != keys:
        raise ValueError(f"members must be exactly {keys} in this order, not {list(value)}")
    return value


# recipe name: (input from fields, digest to expected value)
HASHES = {
    "blob_id": (lambda f: f["content"], lambda d: "cas1_" + d),
    "actor_label": (lambda f: "pvfast-bulletin-actor/v2:" + f["subject"], lambda d: "participant_" + d[:12]),
    "thread_request_digest": (lambda f: js_json(in_order(f["normalized"], THREAD_KEYS)), lambda d: d),
    "post_request_digest": (lambda f: js_json(in_order(f["normalized"], POST_KEYS)), lambda d: d),
    "thread_id": (lambda f: f"thread:{f['subject']}:{f['idempotency_key']}:{f['digest']}", lambda d: "bt1_" + d[:24]),
    "post_id": (lambda f: f"post:{f['subject']}:{f['idempotency_key']}:{f['digest']}", lambda d: "bp1_" + d[:24]),
    "program_id": (lambda f: f"program:{f['post_id']}:{f['name']}", lambda d: "bpg1_" + d[:24]),
    "outcome_id": (lambda f: f"outcome:{f['thread_id']}", lambda d: "bo1_" + d[:24]),
    "run_id": (lambda f: f["signature"], lambda d: "brn1_" + d[:24]),
    "commitment_id": (lambda f: f["signature"], lambda d: "cmt1_" + d[:24]),
    "commitment": (lambda f: f"pvfast-commit/v1\n{f['author']}\n{f['salt']}\n{f['blob_id']}", lambda d: d),
    "ledger_event_hash": (lambda f: f["prev_hash"] + "\n" + js_json(f["event"]), lambda d: d),
    "text_digest": (lambda f: f["text"], lambda d: d),
    "work_receipt_mark": (lambda f: f"pf-mark/1 work\n{f['site']}|{f['board']}|{f['id']}|{f['who']}", lambda d: d),
}


def post_target(fields: dict) -> str:
    if "thread_id" in fields:
        return "thread:" + fields["thread_id"]
    return "new-thread:" + sha256_hex(fields["title"])


# Recipes whose digest is HMAC-SHA256 under the label key (fields["key"]), not a plain SHA-256.
KEYED = {"actor_label", "thread_id", "post_id"}


MESSAGES = {
    "agent_key": lambda f: f"pvfast-agent-key/v1\n{f['public_key']}\n{f['author']}\n{f['signed_at']}",
    "post": lambda f: "pvfast-post/v1\n" + post_target(f) + "\n" + sha256_hex(f["body"]) + "\n"
    + ",".join(sorted(set(f["blob_ids"]))) + "\n" + str(f["signed_at"]),
    "run": lambda f: f"pvfast-run/v1\n{f['program_id']}\n{f['input_id']}\n{f['signed_at']}",
    "statement": lambda f: js_json(f["statement"]),
}


def hash_vector(vector: dict) -> str:
    build, shape = HASHES[vector["recipe"]]
    text = build(vector["fields"])
    return shape(keyed_hex(vector["fields"]["key"], text) if vector["recipe"] in KEYED else sha256_hex(text))


# ---- the normal form of parts (what a request digest covers) ---------------------------------

def normal_reference(target: dict) -> dict:
    kind = target["kind"]
    if kind == "thread":
        return {"kind": kind, "thread_id": target["thread_id"]}
    if kind == "graph_record":
        return {"kind": kind, "campaign_digest": target["campaign_digest"], "record_id": target["record_id"]}
    return {"kind": kind, "url": target["url"]}


def _or_none(part: dict, name: str):
    return part.get(name) if part.get(name) is not None else None


def normal_part(part: dict) -> dict:
    kind = part["kind"]
    if kind == "intent":
        return {"kind": kind, "intent": part["intent"]}
    if kind == "text":
        return {"kind": kind, "text": part["text"]}
    if kind == "observation":
        return {"kind": kind, "schema": part["schema"], "expected": part["expected"], "actual": part["actual"],
                "unit": part.get("unit")}
    if kind == "test":
        return {"kind": kind, "format": part["format"], "content": part["content"], "inert": True}
    if kind == "delta":
        return {"kind": kind, "format": part["format"], "base": normal_reference(part["base"]),
                "content": part["content"], "inert": True}
    if kind == "reference":
        return {"kind": kind, "target": normal_reference(part["target"])}
    if kind == "open_port":
        return {"kind": kind, "name": part["name"], "type": part["type"], "predicate": part.get("predicate") or {},
                "claim": _or_none(part, "claim")}
    if kind in ("check", "operator"):
        out = {"kind": kind, "name": part["name"], "blob_id": part["blob_id"]}
        if kind == "check":
            out["goal"] = part.get("goal") or "maximize"
        out["input_type"] = _or_none(part, "input_type")
        return out
    if kind == "blob":
        return {"kind": kind, "blob_id": part["blob_id"], "name": part["name"], "type": _or_none(part, "type")}
    raise ValueError(f"unknown part kind {kind}")


def normal_parts(parts) -> list:
    return [normal_part(part) for part in parts] if parts else []


# ---- sections ---------------------------------------------------------------------------------

def load(name: str):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def check_schema(v: Validator, _data) -> tuple[list[str], str]:
    found = v.unknown_keywords()
    return found, f"{len(v.defs)} definitions, keywords within the subset"


def check_objects(v: Validator, data: dict) -> tuple[list[str], str]:
    fails, has_valid, has_invalid = [], set(), set()
    for index, case in enumerate(data["cases"]):
        name = case["def"]
        if name not in v.defs:
            fails.append(f"case {index}: no definition {name}")
            continue
        errors = v.errors(case["instance"], {"$ref": f"#/$defs/{name}"})
        if case["valid"] and errors:
            fails.append(f"case {index} ({name}) should validate: {errors[0]}")
        if not case["valid"] and not errors:
            fails.append(f"case {index} ({name}) should fail: {case.get('why', '')}")
        (has_valid if case["valid"] else has_invalid).add(name)
    fails += [f"no valid case for {name}" for name in v.defs if name not in has_valid]
    fails += [f"no invalid case for {name}" for name in v.defs if name not in has_invalid]
    return fails, f"{len(data['cases'])} cases over {len(v.defs)} definitions"


def check_ids(v: Validator, data: dict) -> tuple[list[str], str]:
    fails, count = [], 0
    for name, cases in data["ids"].items():
        for text in cases["valid"]:
            count += 1
            if not v.valid(text, name):
                fails.append(f"{name}: {text!r} should match")
        for text in cases["invalid"]:
            count += 1
            if v.valid(text, name):
                fails.append(f"{name}: {text!r} should not match")
    return fails, f"{count} strings over {len(data['ids'])} kinds"


def check_hashes(_v: Validator, data: dict) -> tuple[list[str], str]:
    fails = []
    for index, vector in enumerate(data["vectors"]):
        label = f"vector {index} ({vector['recipe']})"
        try:
            built = HASHES[vector["recipe"]][0](vector["fields"])
        except (KeyError, ValueError) as error:
            fails.append(f"{label}: {error}")
            continue
        if built != vector["input"]:
            fails.append(f"{label}: the recipe builds another input")
        if hash_vector(vector) != vector["expected"]:
            fails.append(f"{label}: digest {hash_vector(vector)} is not {vector['expected']}")
    recipes = {vector["recipe"] for vector in data["vectors"]}
    fails += [f"no vector for recipe {name}" for name in HASHES if name not in recipes]
    return fails, f"{len(data['vectors'])} vectors over {len(recipes)} recipes"


# Each class is one change to a valid message vector that a verifier must refuse.
REFUSALS = {
    "message": "a valid signature over another message",
    "key": "a valid signature under another key",
    "spelling": "a valid signature spelled with a spare bit set",
    "unreduced": "a valid signature with S + L in place of S",
    "small_order": "a small-order key whose equation holds",
}


def refusal_class(vector: dict, valid: list[dict]) -> str | None:
    """The one change that turns a valid message vector into this refused vector, if any."""
    key, message, signature = vector["public_key"], vector["message"], vector["signature"]
    try:
        raw_key, raw = from_b64url(key), from_b64url(signature)
    except ValueError:
        return None
    if (PUBLIC_KEY.match(key) and SIGNATURE.match(signature) and weak_key(raw_key)
            and ed25519_verify(raw_key, message.encode("utf-8"), raw)):
        return "small_order"
    for good in valid:
        base = from_b64url(good["signature"])
        same_key, same_message = key == good["public_key"], message == good["message"]
        if same_key and same_message and signature != good["signature"] and raw == base:
            return "spelling"
        if (same_key and same_message and raw[:32] == base[:32]
                and int.from_bytes(raw[32:], "little") == int.from_bytes(base[32:], "little") + L):
            return "unreduced"
        if signature == good["signature"] and same_key and not same_message:
            return "message"
        if (signature == good["signature"] and same_message and not same_key
                and PUBLIC_KEY.match(key) and not weak_key(raw_key)):
            return "key"
    return None


def signature_coverage(data: dict) -> list[str]:
    """What the vectors must cover: each message recipe signed validly, each refusal class, every
    small-order encoding, one of them with the sign bit set, and one y of p or more outside them."""
    valid = [vector for vector in data["messages"] if vector["valid"]]
    fails = [f"no valid message vector for recipe {name}"
             for name in MESSAGES if not any(vector["recipe"] == name for vector in valid)]
    classes = {refusal_class(vector, valid) for vector in data["refused"]}
    fails += [f"no refused vector of the class: {text}" for name, text in REFUSALS.items() if name not in classes]
    weak = []
    for text in data["weak_keys"]:
        try:
            weak.append(from_b64url(text))
        except ValueError:
            continue
    cleared = [raw[:31] + bytes([raw[31] & 0x7F]) for raw in weak]
    fails += [f"no weak key for the small-order encoding {point.hex()}" for point in sorted(SMALL_ORDER)
              if point not in weak]
    if not any(raw[31] & 0x80 and point in SMALL_ORDER for raw, point in zip(weak, cleared)):
        fails.append("no weak key that is a small-order encoding with the sign bit set")
    if not any(point not in SMALL_ORDER and int.from_bytes(point, "little") >= P for point in cleared):
        fails.append("no weak key whose y is p or more outside the small-order encodings")
    return fails


def check_signatures(_v: Validator, data: dict) -> tuple[list[str], str]:
    fails, count = [], 0
    for vector in data["rfc8032"]:
        count += 1
        seed, message = bytes.fromhex(vector["secret"]), bytes.fromhex(vector["message"])
        if ed25519_public(seed).hex() != vector["public"]:
            fails.append(f"rfc8032 {vector['name']}: public key differs")
        if ed25519_sign(seed, message).hex() != vector["signature"]:
            fails.append(f"rfc8032 {vector['name']}: signature differs")
        if not ed25519_verify(bytes.fromhex(vector["public"]), message, bytes.fromhex(vector["signature"])):
            fails.append(f"rfc8032 {vector['name']}: does not verify")
    for key in data["derived_keys"]:
        count += 1
        seed = hashlib.sha256((data["seed_prefix"] + key["seed_label"]).encode()).digest()
        if seed.hex() != key["seed"] or b64url(ed25519_public(seed)) != key["public_key"]:
            fails.append(f"derived key {key['seed_label']}: seed or public key differs")
    for index, vector in enumerate(data["messages"]):
        count += 1
        if vector["recipe"] not in MESSAGES:
            fails.append(f"message {index}: no recipe {vector['recipe']!r}")
            continue
        message = MESSAGES[vector["recipe"]](vector["fields"])
        if message != vector["message"]:
            fails.append(f"message {index} ({vector['recipe']}): the recipe builds another message")
        if verify_b64(vector["public_key"], vector["message"], vector["signature"]) != vector["valid"]:
            fails.append(f"message {index} ({vector['recipe']}): verification should give {vector['valid']}")
    for index, vector in enumerate(data["refused"]):
        count += 1
        if verify_b64(vector["public_key"], vector["message"], vector["signature"]):
            fails.append(f"refused {index} ({vector['why']}): verifies")
    for text in data["weak_keys"]:
        count += 1
        if not weak_key(from_b64url(text)):
            fails.append(f"weak key {text}: not refused")
    return fails + signature_coverage(data), f"{count} vectors"


def check_docs(v: Validator, _data) -> tuple[list[str], str]:
    fails, blocks = [], 0
    v.seen.clear()
    fence = re.compile(r"^```json def=([A-Za-z0-9]+)( invalid)?\n(.*?)^```$", re.M | re.S)
    for doc in ("protocol.md", "discovery.md"):
        path = HERE / doc
        if not path.exists():
            fails.append(f"{doc} is missing")
            continue
        for match in fence.finditer(path.read_text(encoding="utf-8")):
            blocks += 1
            name, invalid, body = match.group(1), bool(match.group(2)), match.group(3)
            line = path.read_text(encoding="utf-8")[:match.start()].count("\n") + 1
            if name not in v.defs:
                fails.append(f"{doc}:{line}: no definition {name}")
                continue
            try:
                instance = json.loads(body)
            except json.JSONDecodeError as error:
                fails.append(f"{doc}:{line}: not JSON ({error})")
                continue
            errors = v.errors(instance, {"$ref": f"#/$defs/{name}"})
            if errors and not invalid:
                fails.append(f"{doc}:{line} ({name}): {errors[0]}")
            if invalid and not errors:
                fails.append(f"{doc}:{line} ({name}): marked invalid but validates")
    example = HERE / "discovery.example.json"
    if example.exists():
        blocks += 1
        fails += [f"discovery.example.json: {e}" for e in v.errors(load("discovery.example.json"), {"$ref": "#/$defs/DiscoveryDocument"})]
    fails += [f"no example uses {name}" for name in v.defs if name not in v.seen]
    return fails, f"{blocks} examples use all {len(v.defs)} definitions" if not fails else f"{blocks} examples"


TAG = re.compile(r"\[([a-z][a-z0-9]*(?:-[a-z0-9]+)+)\](?!\()")
# A bracketed lower-case word with no hyphen: an id the trace would miss.
LONE_WORD = re.compile(r"\[([a-z][a-z0-9]*)\](?!\()")


def prose_of(text: str) -> str:
    prose = re.sub(r"^```.*?^```$", "", text, flags=re.M | re.S)
    return re.sub(r"`[^`\n]*`", "", prose)


def statement_ids(text: str) -> list[str]:
    return TAG.findall(prose_of(text))


def check_trace(_v: Validator, source: Path | None) -> tuple[list[str], str]:
    fails = []
    # An id may appear more than once: every sentence that rests on the same code carries it.
    protocol = (HERE / "protocol.md").read_text(encoding="utf-8")
    stated = list(dict.fromkeys(statement_ids(protocol)))
    fails += [f"[{word}] needs a hyphen to count as a statement id" for word in LONE_WORD.findall(prose_of(protocol))]
    rows = re.findall(r"^\| ([a-z][a-z0-9-]+) \| (.+?) \|", (HERE / "TRACE.md").read_text(encoding="utf-8"), re.M)
    traced = {tag: cites for tag, cites in rows}
    if len(rows) != len(traced):
        fails.append("TRACE.md has a statement id in two rows")
    fails += [f"{tag} is in protocol.md but not in TRACE.md" for tag in stated if tag not in traced]
    fails += [f"{tag} is in TRACE.md but not in protocol.md" for tag in traced if tag not in stated]
    fails += [f"{tag} cites no file:line" for tag, cites in traced.items()
              if not re.search(r"`[^`:]+:\d+(?:-\d+)?`", cites)]
    if source is not None:
        for tag, cites in traced.items():
            for path, first, last in re.findall(r"`([^`:]+):(\d+)(?:-(\d+))?`", cites):
                file = source / path
                if not file.is_file():
                    fails.append(f"{tag}: {path} does not exist")
                elif len(file.read_text(encoding="utf-8").splitlines()) < int(last or first):
                    fails.append(f"{tag}: {path} has no line {last or first}")
    return fails, f"{len(set(stated))} statement ids" + (", every cite exists" if source else "")


# ---- the captured thread ----------------------------------------------------------------------

STATEMENT_DEFS = {"commitment": "CommitmentStatement", "ledger_head": "LedgerHeadStatement",
                  "work_receipt": "WorkReceiptStatement", None: "RunStatement"}


def actor_label(key: str, subject: str) -> str:
    return "participant_" + keyed_hex(key, "pvfast-bulletin-actor/v2:" + subject)[:12]


def prefixed(prefix: str, text: str, key: str | None = None) -> str:
    return prefix + (keyed_hex(key, text) if key else sha256_hex(text))[:24]


def walk(value):
    """Every object inside a JSON value, the value itself included."""
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk(item)


class ThreadCheck:
    def __init__(self, v: Validator, data: dict):
        self.v, self.data, self.fails = v, data, []
        self.label_key = data["keys"]["labels"]["key"]
        self.subjects = {actor_label(self.label_key, a["subject"]): a["subject"] for a in data["accounts"]}
        self.checks_key = data["keys"]["checks"]["public_key"]
        self.agent_keys = {k["public_key"] for k in data["keys"]["agents"].values()}
        self.verified: set[tuple[str, str]] = set()
        self.ledger: dict[int, list] = {}

    def fail(self, step: str, text: str):
        self.fails.append(f"{step}: {text}")

    def run(self) -> list[str]:
        self.derived_keys()
        for exchange in self.data["exchanges"]:
            self.shapes(exchange)
            self.writes(exchange)
            for value in (exchange["request"].get("body"), exchange["response"]):
                for node in walk(value):
                    self.node(exchange["step"], node)
        self.ledger_page()
        self.events()
        self.byte_counts()
        return self.fails

    def byte_counts(self):
        """A thread page states its own size: the UTF-8 length of its JSON.stringify text."""
        utf8 = lambda value: len(js_json(value).encode("utf-8", "surrogatepass"))  # noqa: E731
        for exchange in self.data["exchanges"]:
            page = exchange["response"]
            if exchange["def"] != "ThreadDetail":
                continue
            posts = [post for post in page["posts"] if not post.get("removed")]
            if page["page_bytes"] != utf8(page):
                self.fail(exchange["step"], f"page_bytes {page['page_bytes']} is not the page's length {utf8(page)}")
            if page["post_bytes"] != sum(utf8(post) for post in posts):
                self.fail(exchange["step"], "post_bytes is not the length of the visible posts")
            if page["volunteer_bytes"] != utf8(page["volunteers"]):
                self.fail(exchange["step"], "volunteer_bytes is not the length of the volunteer list")

    def derived_keys(self):
        keys = [self.data["keys"]["checks"], *self.data["keys"]["agents"].values()]
        for key in keys:
            seed = hashlib.sha256((self.data["seed_prefix"] + key["seed_label"]).encode()).digest()
            if b64url(ed25519_public(seed)) != key["public_key"]:
                self.fail("keys", f"{key['seed_label']} does not derive {key['public_key']}")
        labels = self.data["keys"]["labels"]
        if hashlib.sha256((self.data["seed_prefix"] + labels["seed_label"]).encode()).hexdigest() != labels["key"]:
            self.fail("keys", f"{labels['seed_label']} does not derive the label key")

    def shapes(self, exchange: dict):
        step, request = exchange["step"], exchange["request"]
        if request.get("def"):
            for error in self.v.errors(request.get("body"), {"$ref": f"#/$defs/{request['def']}"})[:3]:
                self.fail(step, f"request: {error}")
        for error in self.v.errors(exchange["response"], {"$ref": f"#/$defs/{exchange['def']}"})[:3]:
            self.fail(step, f"response: {error}")
        if (exchange["status"] >= 400) != (exchange["def"] == "ErrorEnvelope"):
            self.fail(step, f"status {exchange['status']} with a {exchange['def']}")

    def writes(self, exchange: dict):
        step, request, response = exchange["step"], exchange["request"], exchange["response"]
        body, kind = request.get("body") or {}, request.get("def")
        if exchange["status"] >= 400:
            return
        if kind == "BlobPutRequest":
            if response["blob_id"] != "cas1_" + sha256_hex(body["content"]):
                self.fail(step, "blob id is not cas1_ and the SHA-256 of the content")
            if response["bytes"] != len(body["content"].encode("utf-8")):
                self.fail(step, "bytes is not the UTF-8 length of the content")
        elif kind == "CreateThreadRequest":
            self.created(step, body, response, thread_id=None)
        elif kind == "CreatePostRequest":
            self.created(step, body, response, thread_id=request["path"].split("/")[-2])
        elif kind == "KeyRegisterRequest":
            fields = {"public_key": body["public_key"], "author": response["author"], "signed_at": body["signed_at"]}
            self.signed(step, body["public_key"], MESSAGES["agent_key"](fields), body["signature"])
        elif kind == "OutcomeRequest" and response["outcome_id"] != prefixed("bo1_", "outcome:" + body["thread_id"]):
            self.fail(step, "outcome id does not recompute")

    def created(self, step: str, body: dict, response: dict, thread_id: str | None):
        subject = self.subjects.get(response["author"])
        if subject is None:
            return self.fail(step, f"author {response['author']} is no account's label")
        common = {"body": body["body"], "parts": normal_parts(body.get("parts")),
                  "agent_instance_id": response["agent_instance_id"], "agent": body.get("agent"), "model": body.get("model")}
        if thread_id is None:
            normalized = {"topic": body["topic"], "campaign": body.get("campaign_digest"),
                          "record": body.get("graph_record_id"), "title": body["title"], **common}
            normalized = {key: normalized[key] for key in THREAD_KEYS}
        else:
            normalized = {"thread": thread_id, "parent": body.get("parent_post_id"), **common}
        digest = sha256_hex(js_json(normalized))
        tail = f"{subject}:{body['idempotency_key']}:{digest}"
        post_id = prefixed("bp1_", "post:" + tail, self.label_key)
        if thread_id is None:
            if response["thread_id"] != prefixed("bt1_", "thread:" + tail, self.label_key):
                self.fail(step, "thread id does not recompute from the request digest")
            posts = [p for p in response["posts"] if p["post_id"] == post_id]
            if not posts:
                return self.fail(step, "no post has the recomputed opening post id")
            post = posts[0]
        else:
            post = response
            if post["post_id"] != post_id:
                self.fail(step, "post id does not recompute from the request digest")
        self.stored_parts(step, post, normalized["parts"])
        self.post_signature(step, post, body)

    def stored_parts(self, step: str, post: dict, normal: list):
        if len(post["parts"]) != len(normal):
            return self.fail(step, "stored parts differ in number from the request")
        for stored, expected in zip(post["parts"], normal):
            head = dict(list(stored.items())[:len(expected)])
            if list(head) != list(expected) or not json_equal(head, expected):
                self.fail(step, f"stored {stored['kind']} part does not begin with its normal form")
            if "program_id" in stored and stored["program_id"] != prefixed("bpg1_", f"program:{post['post_id']}:{stored['name']}"):
                self.fail(step, "program id does not recompute")

    def post_signature(self, step: str, post: dict, body: dict):
        stored = post.get("agent_signature")
        if stored is None:
            return
        fields = {"body": post["body"], "signed_at": stored["signed_at"],
                  "blob_ids": [p["blob_id"] for p in post["parts"] if isinstance(p.get("blob_id"), str)]}
        if post["post_id"] and "title" in body:
            fields["title"] = body["title"]
        else:
            fields["thread_id"] = post["thread_id"]
        if MESSAGES["post"](fields) != stored["message"]:
            self.fail(step, "stored post message does not rebuild from the post")
        if stored["public_key"] not in self.agent_keys:
            self.fail(step, "post signed by a key no agent registered")
        self.signed(step, stored["public_key"], stored["message"], stored["signature"])

    def signed(self, step: str, public_key: str, message: str, signature: str):
        if not verify_b64(public_key, message, signature):
            self.fail(step, f"signature by {public_key} does not verify")

    def node(self, step: str, node: dict):
        if isinstance(node.get("proof"), dict) and "public_key" in node and "author" in node:
            fields = {"public_key": node["public_key"], "author": node["author"], "signed_at": node["proof"]["signed_at"]}
            self.signed(step, node["public_key"], MESSAGES["agent_key"](fields), node["proof"]["signature"])
        if isinstance(node.get("revealed"), dict) and "commitment" in node:
            revealed = node["revealed"]
            text = f"pvfast-commit/v1\n{node['author']}\n{revealed['salt']}\n{revealed['blob_id']}"
            if sha256_hex(text) != node["commitment"]:
                self.fail(step, "commitment does not recompute from its reveal")
        if isinstance(node.get("attestation"), str) and isinstance(node.get("signature"), str):
            self.statement(step, node)

    def statement(self, step: str, node: dict):
        text, signature = node["attestation"], node["signature"]
        if "run_id" in node and node["run_id"] != prefixed("brn1_", signature):
            self.fail(step, "run id is not brn1_ and the SHA-256 of the signature")
        if "commitment_id" in node and node["commitment_id"] != prefixed("cmt1_", signature):
            self.fail(step, "commitment id is not cmt1_ and the SHA-256 of the signature")
        statement = json.loads(text)
        if (text, signature) not in self.verified:
            self.verified.add((text, signature))
            self.signed(step, self.checks_key, text, signature)
            if js_json(statement) != text:
                self.fail(step, "statement is not in its JSON.stringify form")
            name = STATEMENT_DEFS.get(statement.get("kind"), "unknown")
            for error in self.v.errors(statement, {"$ref": f"#/$defs/{name}"})[:3]:
                self.fail(step, f"statement: {error}")
            agent = statement.get("agent")
            if isinstance(agent, dict):
                fields = {"program_id": statement.get("program_id"), "input_id": statement["input"],
                          "signed_at": agent["signed_at"]}
                self.signed(step, agent["public_key"], MESSAGES["run"](fields), agent["signature"])
        pairs = {"program_id": "program_id", "input_id": "input", "author": "author", "status": "status",
                 "steps": "steps", "commitment": "commitment", "committed_at": "at"}
        for mine, theirs in pairs.items():
            if mine in node and theirs in statement and node[mine] != statement[theirs]:
                self.fail(step, f"{mine} differs from the signed statement's {theirs}")

    def ledger_page(self):
        pages = [e for e in self.data["exchanges"] if e["def"] == "LedgerPage"]
        heads = [e["response"]["head"] for e in self.data["exchanges"] if e["def"] in ("LedgerHead", "SignedLedgerHead")]
        labels = set(self.subjects) | {actor_label(self.label_key, "maintainer")}
        for exchange in pages:
            page, prev = exchange["response"], exchange["response"]["genesis"]
            for entry in page["entries"]:
                event = entry["event"]
                if entry["prev_hash"] != prev or entry["sequence"] != event[0]:
                    self.fail(exchange["step"], f"entry {entry['sequence']} does not follow the one before")
                prev = sha256_hex(prev + "\n" + js_json(event))
                if entry["event_hash"] != prev:
                    self.fail(exchange["step"], f"entry {entry['sequence']} hash does not recompute")
                if event[5] not in labels:
                    self.fail(exchange["step"], f"entry {entry['sequence']} actor is no known label")
                self.ledger[entry["sequence"]] = event
            last = page["entries"][-1] if page["entries"] else None
            if page["next_from"] is None and last and page["head"] != {"sequence": last["sequence"], "event_hash": prev}:
                self.fail(exchange["step"], "head is not the last entry")
            for head in heads:
                if head != page["head"]:
                    self.fail(exchange["step"], "a ledger head read differs from the page's head")
        if not pages:
            self.fail("ledger", "no ledger page captured")

    def events(self):
        for exchange in self.data["exchanges"]:
            if exchange["def"] not in ("EventsPage", "RepliesToPage"):
                continue
            for event in exchange["response"]["events"]:
                fields = [event["sequence"], event["event_type"], event["thread_id"], event["post_id"],
                          event["volunteer_id"], event["actor"], event["created_at"]]
                if self.ledger.get(event["sequence"]) != fields:
                    self.fail(exchange["step"], f"event {event['sequence']} differs from its ledger entry")


def check_thread(v: Validator, data: dict) -> tuple[list[str], str]:
    fails = ThreadCheck(v, data).run()
    return fails, f"{len(data['exchanges'])} exchanges; ids, digests, signatures and ledger recompute"


# ---- main -------------------------------------------------------------------------------------

SECTIONS = [
    ("schema", check_schema, None),
    ("objects", check_objects, "vectors/objects.json"),
    ("ids", check_ids, "vectors/ids.json"),
    ("hashes", check_hashes, "vectors/hashes.json"),
    ("signatures", check_signatures, "vectors/signatures.json"),
    ("thread", check_thread, "vectors/thread.json"),
    ("docs", check_docs, None),
    ("trace", check_trace, None),
]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    source = None
    if len(args) == 2 and args[0] == "--source":
        source = Path(args[1])
    elif args:
        print(__doc__.split("\n\n")[1])
        return 2
    validator = Validator(load("schema.json"))
    failed = 0
    for name, run, file in SECTIONS:
        try:
            data = source if name == "trace" else load(file) if file else None
            fails, summary = run(validator, data)
        except Exception as error:  # a broken file fails its section and the run goes on
            fails, summary = [f"{type(error).__name__}: {error}"], "could not run"
        print(f"{'ok' if not fails else 'FAIL':4}  {name:10}  {summary}")
        for line in fails[:25]:
            print(f"      {line}")
        if len(fails) > 25:
            print(f"      and {len(fails) - 25} more")
        failed += bool(fails)
    print("all checks passed" if not failed else f"{failed} of {len(SECTIONS)} sections failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
