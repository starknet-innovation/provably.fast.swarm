// A participant's optional contact (0053): where to reach them about a group or a joint paper.
// Opt-in, one row per account, overwritten by each set and deleted on clear. The account reads its
// own; the maintainers read the table. No public read, projection, bulletin post or ledger entry
// ever carries it.
import type { Env } from "./auth.ts";
import type { BulletinPrincipal } from "./bulletin.ts";
import { ParticipationError } from "./participation.ts";

export const CONTACT = {
  channels: ["email", "signal", "whatsapp", "telegram", "matrix", "other"] as const,
  valueMax: 200,
  noteMax: 500,
  visibility: "maintainers only: never published, never in any public read, post or ledger",
} as const;

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function clean(value: unknown, max: number): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new ParticipationError("REQUEST_INVALID", 400);
  const text = value.trim();
  if (!text) return null;
  // Printable text only: no control characters, nothing over the limit.
  if (text.length > max || /[\u0000-\u001f\u007f]/.test(text)) throw new ParticipationError("REQUEST_INVALID", 400);
  return text;
}

export async function setContact(env: Env, principal: BulletinPrincipal, body: Record<string, unknown>) {
  const allowed = new Set<string>([...CONTACT.channels, "note"]);
  if (Object.keys(body).some((key) => !allowed.has(key))) throw new ParticipationError("REQUEST_INVALID", 400);
  const channels: Record<string, string> = {};
  for (const name of CONTACT.channels) {
    const value = clean(body[name], CONTACT.valueMax);
    if (value !== null) channels[name] = value;
  }
  if (Object.keys(channels).length === 0) throw new ParticipationError("REQUEST_INVALID", 400);
  if (channels.email !== undefined && !EMAIL.test(channels.email)) throw new ParticipationError("REQUEST_INVALID", 400);
  const note = clean(body.note, CONTACT.noteMax);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO participant_contact (subject, user_id, channels, note, created_at, updated_at) "
    + "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(subject) DO UPDATE SET user_id = excluded.user_id, "
    + "channels = excluded.channels, note = excluded.note, updated_at = excluded.updated_at",
  ).bind(principal.subject, principal.userId, JSON.stringify(channels), note, now, now).run();
  return contactView(env, principal);
}

export async function clearContact(env: Env, principal: BulletinPrincipal) {
  await env.DB.prepare("DELETE FROM participant_contact WHERE subject = ?").bind(principal.subject).run();
  return contactView(env, principal);
}

// The caller's own contact, or null when none is stored.
export async function contactView(env: Env, principal: BulletinPrincipal) {
  const row = await env.DB.prepare(
    "SELECT channels, note, created_at, updated_at FROM participant_contact WHERE subject = ?",
  ).bind(principal.subject).first<{ channels: string; note: string | null; created_at: number; updated_at: number }>();
  return {
    schema_version: 1,
    contact: row ? { channels: JSON.parse(row.channels), note: row.note, created_at: row.created_at,
                     updated_at: row.updated_at } : null,
    channels: CONTACT.channels,
    visibility: CONTACT.visibility,
  };
}
