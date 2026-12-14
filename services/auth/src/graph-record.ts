// Research-record identity shared by every Worker writer (admin.ts and
// discussion.ts): byte-identical to research_graph.py.
import { ParticipationError } from "./participation.ts";

export async function sha256Text(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Python's research graph uses json.dumps(..., ensure_ascii=True). Keep the
// Worker-generated record identity byte-identical even when a lead title or
// model label contains non-ASCII text. ensure_ascii also escapes DEL (U+007F).
export function graphCanonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (character) =>
      `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
  }
  if (Array.isArray(value)) return `[${value.map(graphCanonicalJson).join(",")}]`;
  if (!value || typeof value !== "object") throw new ParticipationError("INTAKE_CORRUPT", 500);
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map((key) =>
    `${graphCanonicalJson(key)}:${graphCanonicalJson(object[key])}`).join(",")}}`;
}

export async function researchRecordId(record: Record<string, unknown>): Promise<string> {
  // The domain carries the version, as in research_graph.research_record_id.
  if (record.schema_version !== 1 && record.schema_version !== 2) {
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  }
  const material = { ...record };
  delete material.record_id;
  return `rgr1_${await sha256Text(
    `provably.fast/research-record/v${record.schema_version}\0${graphCanonicalJson(material)}\n`,
  )}`;
}

// Ledger v2 identity (internal #345). Every hosted writer emits v2: the contributor is
// the authenticated account that owns the intake, never caller input, and the
// executor is server-set provenance.instance_id. Model is self-reported.
// A stored owner subject that is not a canonical GitHub id is corrupt intake.
export function contributorOf(subject: unknown): string {
  if (typeof subject !== "string" || !/^[1-9][0-9]{0,15}$/.test(subject)) {
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  }
  return `github-${subject}`;
}

export async function snapshotId(campaign: string, previous: string | null,
                                 records: Record<string, unknown>[]): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256",
    new TextEncoder().encode(JSON.stringify({ campaign, previous, records })));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
