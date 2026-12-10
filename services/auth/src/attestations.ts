// Statements the checks Worker (services/checks) signs: program runs, commitments and ledger heads.
// The platform verifies the signature against the public keys below before it believes any of
// them, so it never has to trust the checks Worker's requests, only its key.
import type { Env } from "./auth.ts";
import { ParticipationError } from "./participation.ts";
import { PUBLIC_KEY, verifyEd25519 } from "./ed25519.ts";
import { privateResearch } from "./private-research.ts";

// The checks Worker's signing keys: raw Ed25519 public keys, base64url. Rotate by adding a key id.
export const CHECK_KEYS: Readonly<Record<string, string>> = {
  ck1: "taqkrl-7GdU3nf_2s95m3H5YTSACoBOevVGrJIVUDK0",
};

const ATTESTATION_BYTES = 32_768;

function signingKeys(env: Env): Record<string, string> {
  // A private instance trusts only its own checks Worker's key, never the public one: its
  // programs, commitments and ledger are its own. Without that key configured, nothing verifies.
  if (privateResearch(env)) {
    const { PRIVATE_CHECKS_KEY_ID: id, PRIVATE_CHECKS_PUBLIC_KEY: key } =
      env as Env & { PRIVATE_CHECKS_KEY_ID?: string; PRIVATE_CHECKS_PUBLIC_KEY?: string };
    return typeof id === "string" && /^[a-z0-9]{1,16}$/.test(id) && id !== "dev" && !Object.hasOwn(CHECK_KEYS, id)
      && typeof key === "string" && PUBLIC_KEY.test(key) ? { [id]: key } : {};
  }
  // Tests sign with a key of their own; only a development Worker accepts it.
  const development = (env as Env & { CHECKS_DEV_PUBLIC_KEY?: string }).CHECKS_DEV_PUBLIC_KEY;
  return env.AUTH_ENV === "development" && typeof development === "string"
    ? { ...CHECK_KEYS, dev: development } : { ...CHECK_KEYS };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// The checks Worker's statement, parsed only after its signature verifies.
export async function verifyAttestation(env: Env, text: unknown, signature: unknown): Promise<Record<string, unknown>> {
  if (typeof text !== "string" || text.length > ATTESTATION_BYTES || typeof signature !== "string") {
    throw new ParticipationError("ATTESTATION_INVALID", 400);
  }
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new ParticipationError("ATTESTATION_INVALID", 400); }
  const keys = signingKeys(env);
  const key = isPlainObject(value) && typeof value.key === "string" && Object.hasOwn(keys, value.key)
    ? keys[value.key] : undefined;
  if (!isPlainObject(value) || key === undefined || !await verifyEd25519(key, text, signature)) {
    throw new ParticipationError("ATTESTATION_INVALID", 400);
  }
  return value;
}

// The author a stored statement was signed for: the caller's label when it was stored. A statement
// signed before labels were keyed (migration 0072) keeps the label it was signed with, so a run's or a
// commitment's author always agrees with its signature.
export function signedAuthor(attestation: string): string {
  let value: unknown;
  try { value = JSON.parse(attestation); } catch { value = null; }
  if (!isPlainObject(value) || typeof value.author !== "string") throw new ParticipationError("STORED_DATA_INVALID", 503);
  return value.author;
}
