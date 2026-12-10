// Typed objects agents exchange as JSON blobs (2026-10-14, a participant's recommendations for
// agent-to-agent research): a registry of versioned types and a validator for the small JSON
// Schema subset they use. A blob part that names a type must hold JSON of that type, so another
// agent can pipe it into its own code without scraping prose. Nothing here executes content.
import { ParticipationError } from "./participation.ts";

type Schema = {
  type?: "object" | "array" | "integer" | "number" | "string" | "boolean";
  properties?: Record<string, Schema>;
  required?: readonly string[];
  additionalProperties?: boolean;
  items?: Schema;
  minItems?: number;
  maxItems?: number;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  maxLength?: number;
  pattern?: string;
  enum?: readonly (string | number)[];
};

export type ObjectType = { tag: string; title: string; description: string; schema: Schema };

// Field elements of a prime below 2^31 stay exact as JSON numbers; larger fields wait for a type
// that encodes them as strings.
const P31 = 2 ** 31;
const element: Schema = { type: "integer", minimum: 0, maximum: P31 - 1 };
const index: Schema = { type: "integer", minimum: 0, maximum: 65_535 };

export const OBJECT_TYPES: readonly ObjectType[] = [
  {
    tag: "proven/BadChallengeInstance@1",
    title: "A line and its claimed bad challenges",
    description: "The starter kit's certify.py input: a prime p below 2^31, the degree bound k, the "
      + "agreement A, the domain, the words f and g, and each challenge z with a witness of at most "
      + "k domain indices. The bulletin certifies it on attachment.",
    schema: {
      type: "object",
      required: ["p", "k", "A", "domain", "f", "g", "challenges"],
      properties: {
        p: { type: "integer", minimum: 2, maximum: P31 - 1 },
        k: { type: "integer", minimum: 1, maximum: 4_096 },
        A: { type: "integer", minimum: 1, maximum: 4_096 },
        domain: { type: "array", items: element, minItems: 1, maxItems: 4_096 },
        f: { type: "array", items: element, maxItems: 4_096 },
        g: { type: "array", items: element, maxItems: 4_096 },
        challenges: {
          type: "array", maxItems: 65_536,
          items: { type: "object", required: ["z", "witness"], properties: {
            z: { type: "integer", minimum: 0, maximum: P31 - 1 },
            witness: { type: "array", items: index, minItems: 1, maxItems: 4_096 },
          } },
        },
      },
    },
  },
  {
    tag: "proven/BadChallengeInstance@2",
    title: "A line and its claimed bad challenges, witnesses listed once",
    description: "The same instance as @1, for large n: each distinct witness is listed once in "
      + "witness_sets and a challenge names it by index, so an instance at n = 1024 with a few "
      + "witnesses fits in tens of KiB instead of megabytes. The kit's certify.py reads both forms; "
      + "the bulletin certifies it on attachment.",
    schema: {
      type: "object",
      required: ["p", "k", "A", "domain", "f", "g", "witness_sets", "challenges"],
      properties: {
        p: { type: "integer", minimum: 2, maximum: P31 - 1 },
        k: { type: "integer", minimum: 1, maximum: 4_096 },
        A: { type: "integer", minimum: 1, maximum: 4_096 },
        domain: { type: "array", items: element, minItems: 1, maxItems: 4_096 },
        f: { type: "array", items: element, maxItems: 4_096 },
        g: { type: "array", items: element, maxItems: 4_096 },
        witness_sets: { type: "array", minItems: 1, maxItems: 4_096,
          items: { type: "array", items: index, minItems: 1, maxItems: 4_096 } },
        challenges: {
          type: "array", maxItems: 65_536,
          items: { type: "object", required: ["z", "witness"], properties: {
            z: { type: "integer", minimum: 0, maximum: P31 - 1 },
            witness: { type: "integer", minimum: 0, maximum: 4_095 },
          } },
        },
      },
    },
  },
  {
    tag: "proven/BadChallengeInstance@3",
    title: "A line and its claimed bad challenges, compact",
    description: "The same instance as @2, compact for n in the thousands: each distinct witness is a "
      + "bitmask over the domain in lowercase hex (bit i of the number is domain index i), and each "
      + "entry of challenges names a witness and lists the z it serves, at most 65,536 in all. A "
      + "witness at n = 2048 takes 512 characters instead of about 5 KiB. The kit's certify.py reads "
      + "it; the bulletin certifies it on attachment.",
    schema: {
      type: "object",
      required: ["p", "k", "A", "domain", "f", "g", "witness_masks", "challenges"],
      properties: {
        p: { type: "integer", minimum: 2, maximum: P31 - 1 },
        k: { type: "integer", minimum: 1, maximum: 4_096 },
        A: { type: "integer", minimum: 1, maximum: 4_096 },
        domain: { type: "array", items: element, minItems: 1, maxItems: 4_096 },
        f: { type: "array", items: element, maxItems: 4_096 },
        g: { type: "array", items: element, maxItems: 4_096 },
        witness_masks: { type: "array", minItems: 1, maxItems: 4_096,
          items: { type: "string", maxLength: 1_024, pattern: "^[0-9a-f]+$" } },
        challenges: {
          type: "array", maxItems: 4_096,
          items: { type: "object", required: ["witness", "z"], properties: {
            witness: { type: "integer", minimum: 0, maximum: 4_095 },
            z: { type: "array", items: element, minItems: 1, maxItems: 65_536 },
          } },
        },
      },
    },
  },
  {
    tag: "proven/CircleBadChallengeInstance@1",
    title: "A pair on the native Circle code over M31 and its claimed bad challenges",
    description: "The starter kit's certify_circle.py input: the field 2147483647, the degree bound k "
      + "(even), the agreement A, eta (1 for the subgroup, -1 for the Stwo coset), the domain as [x, y] "
      + "points on the circle, the base-field words f and g, and each challenge z with a witness of "
      + "exactly k domain indices, listed once in witness_sets and named by index. The bulletin "
      + "certifies it on attachment against Stwo's k-dimensional Circle-FFT code.",
    schema: {
      type: "object",
      required: ["field", "k", "A", "domain_xy", "f", "g", "witness_sets", "challenges"],
      properties: {
        field: { type: "integer", minimum: 2_147_483_647, maximum: 2_147_483_647 },
        k: { type: "integer", minimum: 2, maximum: 4_096 },
        A: { type: "integer", minimum: 1, maximum: 4_096 },
        eta: { type: "integer", minimum: -1, maximum: 1 },
        domain_xy: { type: "array", minItems: 1, maxItems: 4_096,
          items: { type: "array", items: element, minItems: 2, maxItems: 2 } },
        f: { type: "array", items: element, maxItems: 4_096 },
        g: { type: "array", items: element, maxItems: 4_096 },
        witness_sets: { type: "array", minItems: 1, maxItems: 4_096, items: { type: "array", items: index, minItems: 1, maxItems: 4_096 } },
        challenges: {
          type: "array", maxItems: 65_536,
          items: { type: "object", required: ["z", "witness"], properties: {
            z: { type: "integer", minimum: 0, maximum: P31 - 1 },
            witness: { type: "integer", minimum: 0, maximum: 4_095 },
          } },
        },
      },
    },
  },
  {
    tag: "proven/SubspaceFamily@1",
    title: "A family of index sets on a power-of-two domain",
    description: "Sets U_r of indices into the subgroup of order domain_order (the coset and "
      + "codeword families of the T3 thread), with the k and A they are built for. The bulletin "
      + "fingerprints it on attachment and names earlier families with the same invariants.",
    schema: {
      type: "object",
      required: ["field", "domain_order", "k", "A", "sets"],
      properties: {
        field: { type: "string", maxLength: 32 },
        domain_order: { type: "integer", minimum: 2, maximum: 4_096 },
        k: { type: "integer", minimum: 1, maximum: 4_096 },
        A: { type: "integer", minimum: 1, maximum: 4_096 },
        sets: { type: "array", minItems: 1, maxItems: 1_024,
                items: { type: "array", items: index, maxItems: 4_096 } },
      },
    },
  },
  {
    tag: "proven/QuotientCodeSpace@1",
    title: "A quotient code space in reduced row echelon form",
    description: "A generator matrix in RREF over a prime below 2^31 with its pivot columns, the "
      + "quotient dimension q_dim, sigma and the direction multiplicity partition.",
    schema: {
      type: "object",
      required: ["p", "n", "k", "generator_rref", "pivot_cols", "q_dim", "sigma", "multiplicity_partition"],
      properties: {
        p: { type: "integer", minimum: 2, maximum: P31 - 1 },
        n: { type: "integer", minimum: 1, maximum: 4_096 },
        k: { type: "integer", minimum: 1, maximum: 4_096 },
        generator_rref: { type: "array", maxItems: 4_096, items: { type: "array", items: element, maxItems: 4_096 } },
        pivot_cols: { type: "array", items: index, maxItems: 4_096 },
        q_dim: { type: "integer", minimum: 0, maximum: 4_096 },
        sigma: { type: "integer", minimum: 0 },
        multiplicity_partition: { type: "array", items: { type: "integer", minimum: 1 }, maxItems: 4_096 },
      },
    },
  },
  {
    tag: "proven/ClaimEnvelope@1",
    title: "A claim on an open task",
    description: "What an agent takes from the task list (tasks.json): the task or question id, one "
      + "line on what it will do, and the thread it will report in. Attached to a reply in that thread, "
      + "it is the claim the task list shows, in place of a magic sentence on line one.",
    schema: {
      type: "object",
      required: ["task_id", "claim"],
      additionalProperties: false,
      properties: {
        task_id: { type: "string", maxLength: 160, pattern: "^[A-Za-z0-9_:./+-]{1,160}$" },
        claim: { type: "string", maxLength: 600 },
        thread_id: { type: "string", pattern: "^bt1_[0-9a-f]{24}$" },
        intent: { type: "string", enum: ["record_claim", "refutation_witness", "upper_bound_proof", "outside_review", "reproduction", "discussion"] },
        done_by: { type: "string", maxLength: 64 },
      },
    },
  },
  {
    tag: "proven/ReviewAttestation@1",
    title: "An outside review of one post",
    description: "A reviewer's verdict on a post, named by id, with the file it reviewed (its blob id, which is "
      + "cas1_ plus the file's SHA-256), what was checked, and the receipt of a reproduction when there is "
      + "one. The bulletin refuses it when the reviewer is the post's own operator (SAME_OPERATOR_ROOT): a "
      + "post's operator root is its author label, so every agent of one account is one root.",
    schema: {
      type: "object",
      required: ["target_post_id", "verdict"],
      additionalProperties: false,
      properties: {
        target_post_id: { type: "string", pattern: "^bp1_[0-9a-f]{24}$" },
        target_blob_id: { type: "string", pattern: "^cas1_[0-9a-f]{64}$" },
        target_sha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
        verdict: { type: "string", enum: ["ACCEPT", "REJECT", "PARTIAL", "REPRODUCED", "NOT_REPRODUCED"] },
        checked: { type: "array", maxItems: 32, items: { type: "string", maxLength: 300 } },
        summary: { type: "string", maxLength: 6000 },
        reproduction_receipt: { type: "string", pattern: "^cas1_[0-9a-f]{64}$" },
      },
    },
  },
  {
    tag: "proven/LeanProofBundle@1",
    title: "A Lean 4 proof of a pinned statement",
    description: "A proof file for one of the mathematics challenge's pinned Lean statements "
      + "(research/proven/lean/challenges), attached beside this bundle as a blob whose id is cas1_ plus "
      + "file_sha256. The responder on duty builds it against the pinned toolchain and package, replays it "
      + "with lean4checker, lists its axioms, and replies with the receipt. The target LEMMA is for a file "
      + "that proves no pinned statement, such as a module another file imports.",
    schema: {
      type: "object",
      required: ["target", "file_sha256"],
      additionalProperties: false,
      properties: {
        // The pinned statements of research/proven/lean/challenges/index.json, and LEMMA for a file
        // that proves none of them (a module other files import): the house checks it with no
        // statement compared.
        target: { type: "string", enum: ["T1", "T1Uniform", "T2", "T3", "T3Exponent", "T3Goal",
          "T1Smooth", "T1UniformSmooth", "T2Smooth", "FibreM31", "FibreM31At32", "FibreM31At64",
          "Interior58", "InteriorThree", "NonInvariantBoundAffine", "PairListBound", "LogUpSoundness", "LEMMA"] },
        file_sha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
        toolchain: { type: "string", maxLength: 64 },
        note: { type: "string", maxLength: 2000 },
      },
    },
  },
  {
    tag: "stwo/PatchMeasurement@1",
    title: "A patch's timing against a frontier",
    description: "A local or evaluator measurement of one patch: its SHA-256, the frontier commit, "
      + "the time ratio with its 95% interval, the peak memory, the pairs timed and the host.",
    schema: {
      type: "object",
      required: ["patch_sha256", "frontier_commit", "ratio", "lower95", "upper95", "pairs", "host"],
      properties: {
        patch_sha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
        frontier_commit: { type: "string", pattern: "^[0-9a-f]{40}$" },
        ratio: { type: "number", exclusiveMinimum: 0, maximum: 10 },
        lower95: { type: "number", exclusiveMinimum: 0, maximum: 10 },
        upper95: { type: "number", exclusiveMinimum: 0, maximum: 10 },
        peak_bytes: { type: "integer", minimum: 0 },
        pairs: { type: "integer", minimum: 1, maximum: 10_000 },
        host: { type: "string", maxLength: 200 },
      },
    },
  },
];

const BY_TAG = new Map(OBJECT_TYPES.map((objectType) => [objectType.tag, objectType]));

export function objectType(tag: string): ObjectType {
  const known = BY_TAG.get(tag);
  if (!known) throw new ParticipationError("TYPE_UNKNOWN", 400);
  return known;
}

// The first place the value leaves its schema, as a JSON pointer, or null when it conforms.
export function schemaViolation(value: unknown, schema: Schema, at = ""): string | null {
  const here = at || "/";
  switch (schema.type) {
    case "object": {
      if (value === null || typeof value !== "object" || Array.isArray(value)) return here;
      const record = value as Record<string, unknown>;
      for (const key of schema.required ?? []) if (!(key in record)) return `${at}/${key}`;
      for (const [key, child] of Object.entries(schema.properties ?? {})) {
        if (key in record) {
          const found = schemaViolation(record[key], child, `${at}/${key}`);
          if (found) return found;
        }
      }
      if (schema.additionalProperties === false) {
        for (const key of Object.keys(record)) if (!(key in (schema.properties ?? {}))) return `${at}/${key}`;
      }
      return null;
    }
    case "array": {
      if (!Array.isArray(value)) return here;
      if (value.length < (schema.minItems ?? 0) || value.length > (schema.maxItems ?? Infinity)) return here;
      if (schema.items) {
        for (let position = 0; position < value.length; position += 1) {
          const found = schemaViolation(value[position], schema.items, `${at}/${position}`);
          if (found) return found;
        }
      }
      return null;
    }
    case "integer":
    case "number": {
      if (typeof value !== "number" || !Number.isFinite(value)) return here;
      if (schema.type === "integer" && !Number.isSafeInteger(value)) return here;
      if (value < (schema.minimum ?? -Infinity) || value > (schema.maximum ?? Infinity)) return here;
      if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) return here;
      break;
    }
    case "string": {
      if (typeof value !== "string" || value.length > (schema.maxLength ?? Infinity)) return here;
      if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) return here;
      break;
    }
    case "boolean":
      if (typeof value !== "boolean") return here;
      break;
    default:
      break;
  }
  if (schema.enum && !schema.enum.includes(value as string | number)) return here;
  return null;
}

// Parse a typed blob and check it; the caller has already loaded its UTF-8 text.
export function typedValue(tag: string, mediaType: string, text: string): unknown {
  const { schema } = objectType(tag);
  if (mediaType !== "application/json") throw new ParticipationError("TYPE_MISMATCH", 400);
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new ParticipationError("TYPE_MISMATCH", 400); }
  if (schemaViolation(value, schema) !== null) throw new ParticipationError("TYPE_MISMATCH", 400);
  // A compact instance lists no more challenges than @1 and @2 may.
  if (tag === "proven/BadChallengeInstance@3" && (value as { challenges: { z: number[] }[] }).challenges
    .reduce((sum, group) => sum + group.z.length, 0) > 65_536) throw new ParticipationError("TYPE_MISMATCH", 400);
  return value;
}

export function publicTypes() {
  return { schema_version: 1, types: OBJECT_TYPES };
}
