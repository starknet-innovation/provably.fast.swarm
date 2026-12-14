"""Unit tests for check.py. Standard library only:

    python3 -m unittest discover -s spec/bulletin/2026-12-08 -p "test_*.py"
"""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402

SCHEMA = check.load("schema.json")


def validator() -> check.Validator:
    return check.Validator(SCHEMA)


class ValidatorTest(unittest.TestCase):
    def test_final_dollar_matches_only_at_the_end(self):
        v = validator()
        self.assertTrue(v.valid("bt1_" + "0" * 24, "ThreadId"))
        self.assertFalse(v.valid("bt1_" + "0" * 24 + "\n", "ThreadId"))

    def test_lengths_count_code_points_and_bytes(self):
        v = validator()
        self.assertTrue(v.valid("\U0001F600" * 160, "Title"))
        self.assertFalse(v.valid("\U0001F600" * 161, "Title"))
        self.assertTrue(v.valid("é" * 64, "IdempotencyKey"))
        self.assertFalse(v.valid("é" * 65, "IdempotencyKey"))

    def test_integer_and_boolean_are_distinct(self):
        v = validator()
        self.assertTrue(v.valid(1.0, "Sequence"))
        self.assertFalse(v.valid(True, "Sequence"))
        self.assertFalse(v.valid(1, "Genesis"))
        self.assertTrue(v.errors(True, {"const": 1}))

    def test_one_of_needs_exactly_one(self):
        v = validator()
        self.assertTrue(v.valid({"input_blob_id": "cas1_" + "0" * 64}, "ChecksRunRequest"))
        self.assertFalse(v.valid({"input_blob_id": "cas1_" + "0" * 64, "input_text": "{}"}, "ChecksRunRequest"))
        self.assertFalse(v.valid({}, "ChecksRunRequest"))

    def test_unknown_keyword_is_reported(self):
        schema = copy.deepcopy(SCHEMA)
        schema["$defs"]["Hex64"]["format"] = "hex"
        self.assertEqual(check.Validator(schema).unknown_keywords(), ["#/$defs/Hex64: format"])

    def test_seen_collects_nested_definitions(self):
        v = validator()
        v.valid({"schema_version": 1, "error": {"code": "NOT_FOUND"}}, "ErrorEnvelope")
        self.assertIn("SchemaVersion", v.seen)


class JsonTextTest(unittest.TestCase):
    def test_numbers_as_ecmascript_writes_them(self):
        cases = {1e21: "1e+21", 1e20: "100000000000000000000", 1e-7: "1e-7", 0.000001: "0.000001",
                 1.5e-7: "1.5e-7", 100.0: "100", 1.5: "1.5", -0.0: "0", 123456789012.5: "123456789012.5",
                 5e-324: "5e-324", 0.1: "0.1", 2 ** 53: "9007199254740992"}
        for value, text in cases.items():
            self.assertEqual(check.js_number(value), text, value)

    def test_strings_as_json_stringify_writes_them(self):
        self.assertEqual(check.js_string('a"\\\b\f\n\r\t\u0001\u001f'), '"a\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f"')
        self.assertEqual(check.js_string("é \u007f"), '"é \u007f"')
        self.assertEqual(check.js_string("\ud800"), '"\\ud800"')

    def test_members_keep_their_order(self):
        self.assertEqual(check.js_json({"b": [1, None, True], "a": {"x": "y"}}), '{"b":[1,null,true],"a":{"x":"y"}}')


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_test_1(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        signature = check.ed25519_sign(seed, b"")
        self.assertTrue(signature.hex().startswith("e5564300c360ac72"))
        self.assertTrue(check.ed25519_verify(check.ed25519_public(seed), b"", signature))
        self.assertFalse(check.ed25519_verify(check.ed25519_public(seed), b"x", signature))

    def test_small_order_key_is_refused_though_the_equation_holds(self):
        identity = bytes([1]) + bytes(31)
        signature = bytes([1]) + bytes(63)
        self.assertTrue(check.ed25519_verify(identity, b"anything", signature))
        self.assertFalse(check.verify_b64(check.b64url(identity), "anything", check.b64url(signature)))


class VectorTest(unittest.TestCase):
    def test_every_invalid_object_fails(self):
        v = validator()
        cases = [c for c in check.load("vectors/objects.json")["cases"] if not c["valid"]]
        self.assertGreater(len(cases), 170)
        for case in cases:
            self.assertFalse(v.valid(case["instance"], case["def"]), case)

    def test_an_invalid_case_marked_valid_is_reported(self):
        data = check.load("vectors/objects.json")
        case = next(c for c in data["cases"] if not c["valid"])
        data["cases"].append({**case, "valid": True})
        fails, _ = check.check_objects(validator(), data)
        self.assertTrue(any("should validate" in f for f in fails))

    def test_every_invalid_id_fails(self):
        v = validator()
        for name, cases in check.load("vectors/ids.json")["ids"].items():
            for text in cases["invalid"]:
                self.assertFalse(v.valid(text, name), (name, text))

    def test_a_wrong_digest_is_reported(self):
        data = check.load("vectors/hashes.json")
        data["vectors"][0]["expected"] = data["vectors"][0]["expected"][:-1] + "0"
        if check.check_hashes(None, data)[0] == []:
            data["vectors"][0]["expected"] = data["vectors"][0]["expected"][:-1] + "1"
        self.assertNotEqual(check.check_hashes(None, data)[0], [])

    def test_a_refused_signature_does_not_verify(self):
        for vector in check.load("vectors/signatures.json")["refused"]:
            self.assertFalse(check.verify_b64(vector["public_key"], vector["message"], vector["signature"]), vector["why"])


class SignatureCoverageTest(unittest.TestCase):
    """Deleting every vector of one signed message kind, one refusal class or one weak-key case
    must fail the check, not pass it with fewer vectors."""

    def setUp(self):
        self.data = check.load("vectors/signatures.json")

    def fails(self) -> list[str]:
        return check.check_signatures(None, self.data)[0]

    def test_the_vectors_cover_every_case(self):
        self.assertEqual(self.fails(), [])

    def test_each_recipe_needs_a_valid_vector(self):
        for name in check.MESSAGES:
            with self.subTest(name):
                self.setUp()
                self.data["messages"] = [vector for vector in self.data["messages"] if vector["recipe"] != name]
                self.assertIn(f"no valid message vector for recipe {name}", self.fails())

    def test_each_refusal_class_needs_a_vector(self):
        for index, vector in enumerate(check.load("vectors/signatures.json")["refused"]):
            with self.subTest(vector["why"]):
                self.setUp()
                del self.data["refused"][index]
                fails = self.fails()
                self.assertEqual(len(fails), 1, fails)
                self.assertTrue(fails[0].startswith("no refused vector of the class: "), fails)

    def test_each_weak_key_case_needs_a_key(self):
        for index, text in enumerate(check.load("vectors/signatures.json")["weak_keys"]):
            with self.subTest(text):
                self.setUp()
                del self.data["weak_keys"][index]
                fails = self.fails()
                self.assertEqual(len(fails), 1, fails)
                self.assertTrue(fails[0].startswith("no weak key "), fails)


class ThreadTest(unittest.TestCase):
    def setUp(self):
        self.data = check.load("vectors/thread.json")

    def exchange(self, step: str) -> dict:
        return next(e for e in self.data["exchanges"] if e["step"] == step)

    def test_the_captured_thread_passes(self):
        self.assertEqual(check.ThreadCheck(validator(), self.data).run(), [])

    def test_changed_blob_content_is_caught(self):
        self.exchange("alice stores notes")["request"]["body"]["content"] = "other"
        self.assertTrue(any("blob id" in f for f in check.ThreadCheck(validator(), self.data).run()))

    def test_changed_request_label_breaks_the_thread_id(self):
        self.exchange("alice opens a thread")["request"]["body"]["model"] = "another-model"
        self.assertTrue(any("thread id" in f for f in check.ThreadCheck(validator(), self.data).run()))

    def test_rewritten_history_is_caught(self):
        self.exchange("read the ledger")["response"]["entries"][0]["event"][6] += 1
        self.assertTrue(any("hash does not recompute" in f for f in check.ThreadCheck(validator(), self.data).run()))

    def test_a_response_outside_its_definition_is_caught(self):
        del self.exchange("read the run")["response"]["run"]["attestation"]
        self.assertTrue(any("missing attestation" in f for f in check.ThreadCheck(validator(), self.data).run()))


class DocsTest(unittest.TestCase):
    def test_statement_ids_skip_code_and_links(self):
        text = "A rule. [ids-thread]\n`[not-this]` and [a-link](x.md)\n```\n[nor-this]\n```\n"
        self.assertEqual(check.statement_ids(text), ["ids-thread"])

    def test_a_lone_word_id_is_seen(self):
        text = "A rule. [suspend]\nA list [x](y.md) and `[code]`.\n"
        self.assertEqual(check.LONE_WORD.findall(check.prose_of(text)), ["suspend"])

    def test_everything_passes(self):
        self.assertEqual(check.main([]), 0)


if __name__ == "__main__":
    unittest.main()
