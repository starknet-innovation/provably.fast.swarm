// A bulletin author's public label: stable attribution derived from the account subject, never the
// subject itself (see the identity notes in bulletin.ts). Programs bind signed runs to it.
//
// The label is HMAC-SHA256 under ACTOR_LABEL_KEY, a Worker secret of 32 random bytes as hex, so a
// label cannot be computed from public inputs: GitHub ids are public and few enough to try them
// all, and a plain hash of the subject would give the account behind any label. New thread and
// post ids are keyed the same way (keyedHex), for the same reason. Without a well-formed key every
// route that needs a label refuses (LABEL_KEY_MISSING) rather than fall back to anything else.
import type { Env } from "./auth.ts";
import { ParticipationError } from "./participation.ts";

const encoder = new TextEncoder();
const KEY_HEX = /^[0-9a-f]{64}$/;
let imported: { secret: string; key: Promise<CryptoKey> } | null = null;

function labelKey(env: Pick<Env, "ACTOR_LABEL_KEY">): Promise<CryptoKey> {
  const secret = env.ACTOR_LABEL_KEY ?? "";
  if (!KEY_HEX.test(secret)) throw new ParticipationError("LABEL_KEY_MISSING", 503);
  if (imported?.secret !== secret) {
    const raw = Uint8Array.from(secret.match(/../g)!, (pair) => parseInt(pair, 16));
    imported = { secret, key: crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]) };
  }
  return imported.key;
}

// HMAC-SHA256 of `message` under the label key, as hex.
export async function keyedHex(env: Pick<Env, "ACTOR_LABEL_KEY">, message: string): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", await labelKey(env), encoder.encode(message));
  return [...new Uint8Array(mac)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function publicActor(env: Pick<Env, "ACTOR_LABEL_KEY">, subject: string): Promise<string> {
  return `participant_${(await keyedHex(env, `pvfast-bulletin-actor/v2:${subject}`)).slice(0, 12)}`;
}
