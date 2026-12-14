import {
  PUBLIC_PREFLIGHT_BASE, STAGED_PUBLIC_PREFLIGHT_BASE,
} from "./public-preflight-base.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const CURRENT_PUBLIC_PREFLIGHT = Object.freeze({
  schema: "provably.fast/public-preflight/v1",
  policyVersion: "stwo-simd-fft-public-policy-v3",
  policyDigest: "29950d299263bd7126027807303622dad2281ce78bec0e34bb7077f0eeefc079",
  minimumClientVersion: "1.4.0",
  campaignId: "stwo-simd-kernel-linux-x86-v1",
  campaignDigest: "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f",
  upstreamCommit: "dd1787bc9748f0afbbede34f47f91bbef64f6f6d",
  upstreamTree: "22505ecee8195e1a3b0800b5b2724c9bc10d1c36",
  paths: {
    "crates/stwo/src/prover/backend/simd/fft/ifft.rs": {
      baseBlob: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
      protectedRegions: [[528, 701]],
    },
    "crates/stwo/src/prover/backend/simd/fft/rfft.rs": {
      baseBlob: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
      protectedRegions: [[547, 723]],
    },
  } as Record<string, { baseBlob: string; protectedRegions: number[][] }>,
});

export const STAGED_PUBLIC_PREFLIGHT = Object.freeze({
  schema: "provably.fast/public-preflight/v1",
  policyVersion: "stwo-simd-backend-public-policy-v6",
  policyDigest: "e2db1bad197a597a6ab201a225e90de785e7511ba034d6ebf887ff64314d75c8",
  minimumClientVersion: "1.5.0",
  campaignId: "stwo-simd-kernel-linux-x86-v5",
  campaignDigest: "5167886bff40018960953e2209c2af82a1b722446754f0ddb8c43057dbb3ae02",
  upstreamCommit: "dd1787bc9748f0afbbede34f47f91bbef64f6f6d",
  upstreamTree: "22505ecee8195e1a3b0800b5b2724c9bc10d1c36",
  paths: {
    "crates/stwo/src/prover/backend/simd/fft/ifft.rs": {
      baseBlob: "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
      protectedRegions: [[528, 701]],
    },
    "crates/stwo/src/prover/backend/simd/fft/rfft.rs": {
      baseBlob: "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
      protectedRegions: [[547, 723]],
    },
    "crates/stwo/src/prover/backend/simd/fft/mod.rs": {
      baseBlob: "469ee98724df8ca97ec5c7a8040c6002f1645a07",
      protectedRegions: [],
    },
    "crates/stwo/src/prover/backend/simd/m31.rs": {
      baseBlob: "4d662ccbebe3850af5ef6930641cb189f842870e",
      protectedRegions: [[634, 739]],
    },
  } as Record<string, { baseBlob: string; protectedRegions: number[][] }>,
});

export type PublicPreflightPolicy = {
  schema: string;
  policyVersion: string;
  policyDigest: string;
  minimumClientVersion: string;
  campaignId: string;
  campaignDigest: string;
  upstreamCommit: string;
  upstreamTree: string;
  paths: Record<string, { baseBlob: string; protectedRegions: number[][] }>;
};

export type PublicPreflightContract = {
  policy: PublicPreflightPolicy;
  baseline: Readonly<Record<string, string>>;
};

const CURRENT_PUBLIC_PREFLIGHT_CONTRACT: PublicPreflightContract = Object.freeze({
  policy: CURRENT_PUBLIC_PREFLIGHT,
  baseline: PUBLIC_PREFLIGHT_BASE,
});

export const STAGED_PUBLIC_PREFLIGHT_CONTRACT: PublicPreflightContract = Object.freeze({
  policy: STAGED_PUBLIC_PREFLIGHT,
  baseline: STAGED_PUBLIC_PREFLIGHT_BASE,
});

// The staged contract is inert until the signed Linux calibration completes.
// Activation switches this one contract selector and regenerates the participant bundle.
const ACTIVE_PUBLIC_PREFLIGHT_CONTRACT = CURRENT_PUBLIC_PREFLIGHT_CONTRACT;
export const PUBLIC_PREFLIGHT = ACTIVE_PUBLIC_PREFLIGHT_CONTRACT.policy;

export type PublicPreflightResult = {
  changedPaths: string[];
  patchDigest: string;
  patchSize: number;
  receiptDigest: string;
  receiptIdentityDigest: string;
};

export class PublicPreflightError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

function fail(code = "PUBLIC_PREFLIGHT_FAILED"): never {
  throw new PublicPreflightError(code);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

function supportedClientVersion(value: unknown, policy: PublicPreflightPolicy): boolean {
  if (typeof value !== "string" || !/^\d+\.\d+\.\d+$/.test(value)) return false;
  const actual = value.split(".").map(Number);
  const minimum = policy.minimumClientVersion.split(".").map(Number);
  for (let index = 0; index < minimum.length; index += 1) {
    if (actual[index] !== minimum[index]) return actual[index] > minimum[index];
  }
  return true;
}

async function sha256(bytes: Uint8Array): Promise<string> {
  const exact = bytes.buffer.slice(
    bytes.byteOffset, bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
  const digest = await crypto.subtle.digest("SHA-256", exact);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number"
      || typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (!isObject(value)) fail("PREFLIGHT_RECEIPT_INVALID");
  return `{${Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

type RustLexState = {
  mode: "code" | "line_comment" | "raw" | "string" | "block_comment";
  hashes?: number;
  escape?: boolean;
  blockDepth?: number;
};

function stripRustNoncode(line: string, state: RustLexState): string {
  let output = "";
  let index = 0;
  while (index < line.length) {
    if (state.mode === "line_comment") break;
    if (state.mode === "raw") {
      const closer = `"${"#".repeat(state.hashes ?? 0)}`;
      const found = line.indexOf(closer, index);
      if (found === -1) return output;
      index = found + closer.length;
      state.mode = "code";
      continue;
    }
    if (state.mode === "string") {
      const quote = '"';
      let escape = state.escape ?? false;
      while (index < line.length) {
        const character = line[index++];
        if (escape) escape = false;
        else if (character === "\\") escape = true;
        else if (character === quote) {
          state.mode = "code";
          break;
        }
      }
      // The omitted newline consumes an escape at the end of this line.
      state.escape = false;
      output += quote;
      continue;
    }
    if (state.mode === "block_comment") {
      let depth = state.blockDepth ?? 1;
      while (index < line.length) {
        const nested = line.slice(index, index + 2);
        if (nested === "/*") {
          depth += 1;
          index += 2;
        } else if (nested === "*/") {
          depth -= 1;
          index += 2;
          if (depth === 0) {
            state.mode = "code";
            state.blockDepth = undefined;
            break;
          }
        } else {
          index += 1;
        }
      }
      if (depth) {
        state.blockDepth = depth;
        return output;
      }
      continue;
    }
    const two = line.slice(index, index + 2);
    if (two === "//") {
      state.mode = "line_comment";
      break;
    }
    if (two === "/*") {
      output += " ";
      state.mode = "block_comment";
      state.blockDepth = 1;
      index += 2;
      continue;
    }
    if (line[index] === "r" || two === "br") {
      let cursor = index + 1;
      if (line[index] === "b" && line[cursor] === "r") cursor += 1;
      let hashes = 0;
      while (line[cursor] === "#") { hashes += 1; cursor += 1; }
      if (line[cursor] === '"') {
        state.mode = "raw";
        state.hashes = hashes;
        index = cursor + 1;
        continue;
      }
    }
    if (line[index] === '"' || line.slice(index, index + 2) === 'b"') {
      state.mode = "string";
      state.escape = false;
      index += line[index] === "b" ? 2 : 1;
      continue;
    }
    const charStart = line.slice(index, index + 2) === "b'" ? index + 1 : index;
    const charLiteral = /^'(?:[^'\\\r\n]|\\(?:[nrt0\\'"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}))'/u
      .exec(line.slice(charStart));
    if (charLiteral) {
      output += "''";
      index = charStart + charLiteral[0].length;
      continue;
    }
    output += line[index++];
  }
  if (state.mode === "line_comment") state.mode = "code";
  return output;
}

function countExecutableTokens(text: string): number {
  const state: RustLexState = { mode: "code" };
  const code = text.split("\n").map((line) => stripRustNoncode(line, state)).join("\n");
  const continuesIdentifier = (character: string | undefined): boolean =>
    character !== undefined && character !== "\u200c" && character !== "\u200d"
      && /\p{XID_Continue}/u.test(character);
  let count = 0;
  for (const match of code.matchAll(/unsafe|target_feature\s*\(/gu)) {
    if (match[0] === "unsafe") {
      const start = match.index;
      const end = start + match[0].length;
      if (code.slice(Math.max(0, start - 2), start) === "r#") continue;
      // Use full code points on both sides, not individual UTF-16 surrogates.
      const before = /.$/u.exec(code.slice(Math.max(0, start - 2), start))?.[0];
      const afterPoint = code.codePointAt(end);
      const after = afterPoint === undefined ? undefined : String.fromCodePoint(afterPoint);
      if (continuesIdentifier(before) || continuesIdentifier(after)) continue;
    }
    count += 1;
  }
  return count;
}

function countDetachedExecutionTokens(text: string): number {
  const state: RustLexState = { mode: "code" };
  const code = text.split("\n").map((line) => stripRustNoncode(line, state)).join("\n");
  return [...code.matchAll(
    /(?<![\p{L}\p{N}_])(?:r#)?(?:spawn|spawn_fifo|spawn_broadcast|spawn_unchecked|build_global|build_scoped|pthread_create|fork|vfork|posix_spawn)(?![\p{L}\p{N}_])/gu,
  )].length;
}

function cfgTestAttributePrefixes(text: string, expectedCount?: number): string[] | null {
  const state: RustLexState = { mode: "code" };
  const code = text.split("\n").map((line) => stripRustNoncode(line, state)).join("\n");
  // Count before constructing prefixes: repeated attached markers otherwise
  // revisit and copy a growing attribute chain quadratically.
  if (expectedCount !== undefined) {
    let count = 0;
    for (const _marker of code.matchAll(/#\[cfg\(test\)\]/g)) {
      if (++count > expectedCount) return null;
    }
    if (count !== expectedCount) return null;
  }
  const prefixes: string[] = [];
  for (const marker of code.matchAll(/#\[cfg\(test\)\]/g)) {
    const end = marker.index;
    let start = end;
    // Outer attributes remain attached across whitespace and comments.
    for (;;) {
      let cursor = start - 1;
      while (cursor >= 0 && /\s/.test(code[cursor])) cursor -= 1;
      if (cursor < 0 || code[cursor] !== "]") break;
      let depth = 1;
      cursor -= 1;
      while (cursor >= 0 && depth) {
        if (code[cursor] === "]") depth += 1;
        if (code[cursor] === "[") depth -= 1;
        cursor -= 1;
      }
      while (cursor >= 0 && /\s/.test(code[cursor])) cursor -= 1;
      if (depth || cursor < 0 || code[cursor] !== "#") break;
      start = cursor;
    }
    prefixes.push(code.slice(start, end).replace(/\s+/g, ""));
  }
  return prefixes;
}

function hasInnerTestGate(text: string): boolean {
  const state: RustLexState = { mode: "code" };
  const code = text.split("\n").map((line) => stripRustNoncode(line, state)).join("\n");
  return /#\s*!\s*\[\s*(?:r#)?(?:cfg|cfg_attr)\s*\(/u.test(code);
}

async function gitBlobDigest(text: string): Promise<string> {
  const bytes = encoder.encode(text);
  const header = encoder.encode(`blob ${bytes.byteLength}\0`);
  const framed = new Uint8Array(header.byteLength + bytes.byteLength);
  framed.set(header);
  framed.set(bytes, header.byteLength);
  const digest = await crypto.subtle.digest("SHA-1", framed);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

type ParsedFile = {
  path: string;
  oldBlob: string;
  candidate: string;
};

function rejectAddedWhitespace(added: string): void {
  // Git checks seven identical marker bytes followed by ASCII whitespace,
  // including the line's terminating LF. Check parsed additions, not headers.
  if (/^([<>=|])\1{6}(?:[ \t\v\f]|$)/.test(added)
      || /[ \t]$/.test(added) || /^[ \t]* \t/.test(added)) {
    fail("PATCH_WHITESPACE_ERROR");
  }
}

function trailingNewlines(value: string): number {
  let count = 0;
  for (let index = value.length - 1; index >= 0 && value[index] === "\n"; index -= 1) {
    count += 1;
  }
  return count;
}

async function parsePatch(
  patch: Uint8Array, contract: PublicPreflightContract,
): Promise<ParsedFile[]> {
  let text: string;
  try { text = decoder.decode(patch); } catch { return fail("PATCH_INVALID"); }
  if (!text.endsWith("\n") || text.includes("\r") || text.includes("\0")) {
    return fail("PATCH_INVALID");
  }
  const lines = text.slice(0, -1).split("\n");
  const files: ParsedFile[] = [];
  let cursor = 0;
  let priorPath = "";
  while (cursor < lines.length) {
    const header = /^diff --git a\/(.+) b\/(.+)$/.exec(lines[cursor++]);
    if (!header || header[1] !== header[2]) return fail("EDIT_SURFACE_VIOLATION");
    const path = header[1];
    const policy = contract.policy.paths[path];
    if (!policy || path <= priorPath) return fail("EDIT_SURFACE_VIOLATION");
    priorPath = path;
    const index = /^index ([0-9a-f]{40})\.\.([0-9a-f]{40}) 100644$/.exec(
      lines[cursor++] ?? "",
    );
    if (!index || index[1] !== policy.baseBlob || index[1] === index[2]) {
      return fail("PATCH_INVALID");
    }
    if (lines[cursor++] !== `--- a/${path}` || lines[cursor++] !== `+++ b/${path}`) {
      return fail("PATCH_INVALID");
    }
    const baseline = contract.baseline[path];
    if (typeof baseline !== "string" || await gitBlobDigest(baseline) !== index[1]) {
      return fail("PUBLIC_POLICY_UNAVAILABLE");
    }
    const baseLines = baseline.endsWith("\n")
      ? baseline.slice(0, -1).split("\n") : baseline.split("\n");
    const candidateLines: string[] = [];
    let baseCursor = 0;
    let hunkCount = 0;
    let previousOldEnd = 0;
    while (cursor < lines.length && !lines[cursor].startsWith("diff --git ")) {
      const hunk = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$/.exec(
        lines[cursor++] ?? "",
      );
      if (!hunk) return fail("PATCH_INVALID");
      hunkCount += 1;
      const oldStart = Number(hunk[1]);
      const oldCount = Number(hunk[2] ?? "1");
      const newStart = Number(hunk[3]);
      const newCount = Number(hunk[4] ?? "1");
      if (!Number.isSafeInteger(oldStart) || oldStart < 0
          || !Number.isSafeInteger(oldCount) || oldCount < 0
          || !Number.isSafeInteger(newCount) || newCount < 0
          || !Number.isSafeInteger(newStart) || newStart < 0
          || oldStart < previousOldEnd || oldCount + newCount === 0) {
        return fail("PATCH_INVALID");
      }
      previousOldEnd = oldStart + oldCount;
      const hunkBaseIndex = oldCount === 0 ? oldStart : oldStart - 1;
      if (hunkBaseIndex < baseCursor || hunkBaseIndex > baseLines.length) {
        return fail("PATCH_INVALID");
      }
      candidateLines.push(...baseLines.slice(baseCursor, hunkBaseIndex));
      const expectedNewStart = candidateLines.length + (newCount === 0 ? 0 : 1);
      if (newStart !== expectedNewStart) return fail("PATCH_INVALID");
      let hunkBaseCursor = hunkBaseIndex;
      let seenOld = 0;
      let seenNew = 0;
      let hunkChanged = false;
      let hasContext = false;
      while (cursor < lines.length && !lines[cursor].startsWith("@@ ")
             && !lines[cursor].startsWith("diff --git ")) {
        const body = lines[cursor++];
        if (!body || ![" ", "+", "-"].includes(body[0])) return fail("PATCH_INVALID");
        if (body[0] === " ") {
          hasContext = true;
          if (baseLines[hunkBaseCursor++] !== body.slice(1)) return fail("PATCH_INVALID");
          candidateLines.push(body.slice(1));
          seenOld += 1;
          seenNew += 1;
        }
        if (body[0] === "-") {
          const changedLine = hunkBaseCursor + 1;
          if (policy.protectedRegions.some(([start, end]) =>
            changedLine >= start && changedLine <= end)) {
            return fail("EDIT_SURFACE_VIOLATION");
          }
          if (baseLines[hunkBaseCursor++] !== body.slice(1)) return fail("PATCH_INVALID");
          seenOld += 1;
          hunkChanged = true;
        }
        if (body[0] === "+") {
          rejectAddedWhitespace(body.slice(1));
          // Match the evaluator's base-side insertion mapping. Context lines
          // are never edits; a pure insertion is anchored only to the already
          // consumed base position, including the trailing region boundary.
          const insertionStart = Math.max(hunkBaseCursor - 1, 1);
          const insertionEnd = hunkBaseCursor;
          if (policy.protectedRegions.some(([start, end]) =>
            insertionStart <= end && insertionEnd >= start)) {
            return fail("EDIT_SURFACE_VIOLATION");
          }
          candidateLines.push(body.slice(1));
          seenNew += 1;
          hunkChanged = true;
        }
      }
      if (!hunkChanged || !hasContext || seenOld !== oldCount || seenNew !== newCount) {
        return fail("PATCH_INVALID");
      }
      baseCursor = hunkBaseCursor;
    }
    if (hunkCount === 0) return fail("PATCH_INVALID");
    candidateLines.push(...baseLines.slice(baseCursor));
    const candidate = `${candidateLines.join("\n")}\n`;
    if (trailingNewlines(candidate) > trailingNewlines(baseline)) {
      return fail("PATCH_WHITESPACE_ERROR");
    }
    if (await gitBlobDigest(candidate) !== index[2]) return fail("PATCH_INVALID");
    // Neither pinned FFT base has inner cfg/cfg_attr gates. A new gate can
    // suppress every evaluator-owned test by disabling its enclosing module.
    if (hasInnerTestGate(candidate)) return fail("EDIT_SURFACE_VIOLATION");
    const baselinePrefixes = cfgTestAttributePrefixes(baseline)!;
    if (JSON.stringify(cfgTestAttributePrefixes(candidate, baselinePrefixes.length))
        !== JSON.stringify(baselinePrefixes)) {
      return fail("EDIT_SURFACE_VIOLATION");
    }
    if (countExecutableTokens(candidate) > countExecutableTokens(baseline)) {
      return fail("EDIT_SURFACE_VIOLATION");
    }
    // Timing invariant: candidate work must finish before the compact RUN
    // response. Policy v6 permits no net-new detached execution identifiers
    // that could continue into untimed output fetches.
    if (contract.policy.policyVersion === "stwo-simd-backend-public-policy-v6"
        && countDetachedExecutionTokens(candidate)
          > countDetachedExecutionTokens(baseline)) {
      return fail("EDIT_SURFACE_VIOLATION");
    }
    files.push({ path, oldBlob: index[1], candidate });
  }
  if (files.length === 0 || files.length > Object.keys(contract.policy.paths).length) {
    return fail("EDIT_SURFACE_VIOLATION");
  }
  return files;
}

export async function validatePublicPreflight(
  patch: Uint8Array, claimedPaths: unknown, receipt: unknown,
): Promise<PublicPreflightResult> {
  return validatePublicPreflightForContract(
    patch, claimedPaths, receipt, ACTIVE_PUBLIC_PREFLIGHT_CONTRACT,
  );
}

export async function validatePublicPreflightForContract(
  patch: Uint8Array, claimedPaths: unknown, receipt: unknown,
  contract: PublicPreflightContract,
): Promise<PublicPreflightResult> {
  // Success establishes that these exact bytes reconstruct regular files from
  // the frozen campaign base, stay inside its edit surface, preserve protected
  // regions and token limits, and match the complete content-addressed receipt.
  const policy = contract.policy;
  const maximumChangedPaths = Object.keys(policy.paths).length;
  if (!isObject(receipt)) fail("PREFLIGHT_RECEIPT_REQUIRED");
  if (!exactKeys(receipt, [
    "schema", "status", "truth_label", "reason_code", "campaign_id",
    "campaign_digest", "public_policy_digest", "base_commit", "base_tree",
    "patch_digest", "patch_size", "changed_paths", "client_version", "completed_at", "checks",
    "violations", "uploaded", "receipt_digest",
  ])) fail("PREFLIGHT_RECEIPT_INVALID");
  const patchDigest = await sha256(patch);
  const receiptBody = { ...receipt };
  delete receiptBody.receipt_digest;
  const receiptDigest = await sha256(encoder.encode(`${canonicalJson(receiptBody)}\n`));
  const requiredChecks = ["source-identity", "canonical-patch", "edit-surface",
    "zero-net-new-executable-tokens", "protected-test-regions"];
  const checks = receipt.checks;
  const valid = receipt.schema === policy.schema
    && receipt.status === "PASS"
    && receipt.truth_label === "PUBLIC_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION"
    && receipt.reason_code === "PUBLIC_PREFLIGHT_PASSED"
    && receipt.campaign_id === policy.campaignId
    && receipt.campaign_digest === policy.campaignDigest
    && receipt.base_commit === policy.upstreamCommit
    && receipt.base_tree === policy.upstreamTree
    && receipt.patch_digest === patchDigest
    && receipt.patch_size === patch.byteLength
    && Array.isArray(receipt.changed_paths)
    && receipt.changed_paths.length > 0
    && receipt.changed_paths.length <= maximumChangedPaths
    && receipt.changed_paths.every((path) => typeof path === "string"
      && Object.hasOwn(policy.paths, path))
    && new Set(receipt.changed_paths).size === receipt.changed_paths.length
    && JSON.stringify(receipt.changed_paths) === JSON.stringify(claimedPaths)
    && receipt.public_policy_digest === policy.policyDigest
    && supportedClientVersion(receipt.client_version, policy)
    && typeof receipt.completed_at === "string"
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(receipt.completed_at)
    && receipt.uploaded === false
    && Array.isArray(receipt.violations) && receipt.violations.length === 0
    && Array.isArray(checks) && checks.length === requiredChecks.length
    && checks.every((check, index) => isObject(check)
      && exactKeys(check, ["name", "outcome"])
      && check.name === requiredChecks[index] && check.outcome === "passed")
    && receipt.receipt_digest === receiptDigest;
  if (!valid) fail("PREFLIGHT_RECEIPT_INVALID");
  const parsed = await parsePatch(patch, contract);
  const changedPaths = parsed.map((file) => file.path);
  if (!Array.isArray(claimedPaths)
      || JSON.stringify(claimedPaths) !== JSON.stringify(changedPaths)
      || JSON.stringify(receipt.changed_paths) !== JSON.stringify(changedPaths)) {
    fail("CHANGED_PATHS_MISMATCH");
  }
  // Completion time changes on a retry; the source and policy identity do not.
  delete receiptBody.completed_at;
  const receiptIdentityDigest = await sha256(
    encoder.encode(`${canonicalJson(receiptBody)}\n`),
  );
  return { changedPaths, patchDigest, patchSize: patch.byteLength,
    receiptDigest, receiptIdentityDigest };
}
