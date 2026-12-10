import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import {
  PUBLIC_PREFLIGHT, STAGED_PUBLIC_PREFLIGHT, STAGED_PUBLIC_PREFLIGHT_CONTRACT,
  PublicPreflightError, validatePublicPreflight,
  validatePublicPreflightForContract,
} from "../src/public-preflight.ts";
import {
  PUBLIC_PREFLIGHT_BASE, STAGED_PUBLIC_PREFLIGHT_BASE,
} from "../src/public-preflight-base.ts";

const path = "crates/stwo/src/prover/backend/simd/fft/ifft.rs";

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
}

function gitBlobDigest(value) {
  const bytes = Buffer.from(value);
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

test("stages the four-file successor without changing active intake", () => {
  assert.equal(PUBLIC_PREFLIGHT.campaignId, "stwo-simd-kernel-linux-x86-v1");
  assert.equal(Object.keys(PUBLIC_PREFLIGHT.paths).length, 2);
  assert.equal(
    STAGED_PUBLIC_PREFLIGHT.campaignId,
    "stwo-simd-kernel-linux-x86-v5",
  );
  assert.deepEqual(
    Object.keys(STAGED_PUBLIC_PREFLIGHT.paths),
    [
      "crates/stwo/src/prover/backend/simd/fft/ifft.rs",
      "crates/stwo/src/prover/backend/simd/fft/rfft.rs",
      "crates/stwo/src/prover/backend/simd/fft/mod.rs",
      "crates/stwo/src/prover/backend/simd/m31.rs",
    ],
  );
  for (const [filePath, policy] of Object.entries(STAGED_PUBLIC_PREFLIGHT.paths)) {
    assert.equal(
      gitBlobDigest(STAGED_PUBLIC_PREFLIGHT_BASE[filePath]),
      policy.baseBlob,
    );
  }
  const body = {
    schema_version: 1,
    policy_version: STAGED_PUBLIC_PREFLIGHT.policyVersion,
    campaign_id: STAGED_PUBLIC_PREFLIGHT.campaignId,
    campaign_digest: STAGED_PUBLIC_PREFLIGHT.campaignDigest,
    upstream: {
      repository: "https://github.com/starkware-libs/proving.git",
      commit: STAGED_PUBLIC_PREFLIGHT.upstreamCommit,
      tree: STAGED_PUBLIC_PREFLIGHT.upstreamTree,
    },
    path_policy: Object.fromEntries(
      Object.entries(STAGED_PUBLIC_PREFLIGHT.paths).map(([filePath, policy]) => [
        filePath,
        {
          base_blob: policy.baseBlob,
          protected_regions: policy.protectedRegions,
        },
      ]),
    ),
    max_patch_bytes: 262144,
    minimum_client_version: STAGED_PUBLIC_PREFLIGHT.minimumClientVersion,
    rules: {
      changed_file_status: "MODIFIED_REGULAR_FILE_ONLY",
      unsafe_tokens: "ZERO_NET_NEW_EXECUTABLE_TOKENS",
      protected_regions: "BASE_CFG_TEST_REGIONS",
      token_patterns: [
        "unsafe", "target_feature(", "spawn", "spawn_fifo", "spawn_broadcast",
        "spawn_unchecked", "build_global", "build_scoped", "pthread_create",
        "fork", "vfork", "posix_spawn",
      ],
      detached_work: "ZERO_NET_NEW_DETACHED_EXECUTION_IDENTIFIERS",
    },
    truth_label: "PUBLIC_STATIC_POLICY_NOT_AN_EVALUATION",
  };
  assert.equal(
    sha256(`${canonical(body)}\n`),
    STAGED_PUBLIC_PREFLIGHT.policyDigest,
  );
});

function validPatch({ filePath = path, line = 10, replacement = "    CACHED_FFT_LOG_SIZE, MIN_FFT_LOG_SIZE, compute_first_twiddles, mul_twiddle, transpose_vecs, // fixture",
                      hunk = null, oldBlob = null, mode = "100644",
                      policy = PUBLIC_PREFLIGHT,
                      baselineMap = PUBLIC_PREFLIGHT_BASE } = {}) {
  const baseline = baselineMap[filePath];
  oldBlob ??= policy.paths[filePath].baseBlob;
  const lines = baseline.slice(0, -1).split("\n");
  const oldLine = lines[line - 1];
  const replacementLines = replacement.split("\n");
  lines.splice(line - 1, 1, ...replacementLines);
  const candidate = `${lines.join("\n")}\n`;
  const newBlob = hunk === null ? gitBlobDigest(candidate) : "a".repeat(40);
  const contextLine = baseline.slice(0, -1).split("\n")[line - 2];
  const body = hunk ?? `@@ -${line - 1},2 +${line - 1},${replacementLines.length + 1} @@\n ${contextLine}\n-${oldLine}\n${replacementLines.map((entry) => `+${entry}`).join("\n")}`;
  return Buffer.from(
    `diff --git a/${filePath} b/${filePath}\n` +
    `index ${oldBlob}..${newBlob} ${mode}\n` +
    `--- a/${filePath}\n+++ b/${filePath}\n${body}\n`,
  );
}

function contextualPatch(line, replacement, context = 3) {
  const baseline = PUBLIC_PREFLIGHT_BASE[path];
  const baseLines = baseline.slice(0, -1).split("\n");
  const candidateLines = [...baseLines];
  candidateLines[line - 1] = replacement;
  const candidate = `${candidateLines.join("\n")}\n`;
  const start = line - context;
  const end = line + context;
  const body = [];
  for (let current = start; current <= end; current += 1) {
    if (current === line) {
      body.push(`-${baseLines[current - 1]}`, `+${replacement}`);
    } else {
      body.push(` ${baseLines[current - 1]}`);
    }
  }
  return Buffer.from(
    `diff --git a/${path} b/${path}\n` +
    `index ${PUBLIC_PREFLIGHT.paths[path].baseBlob}..${gitBlobDigest(candidate)} 100644\n` +
    `--- a/${path}\n+++ b/${path}\n` +
    `@@ -${start},${end - start + 1} +${start},${end - start + 1} @@\n` +
    `${body.join("\n")}\n`,
  );
}

function receipt(patch, changedPaths = [path], overrides = {}, policy = PUBLIC_PREFLIGHT) {
  const body = {
    schema: policy.schema,
    status: "PASS",
    truth_label: "PUBLIC_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION",
    reason_code: "PUBLIC_PREFLIGHT_PASSED",
    campaign_id: policy.campaignId,
    campaign_digest: policy.campaignDigest,
    public_policy_digest: policy.policyDigest,
    base_commit: policy.upstreamCommit,
    base_tree: policy.upstreamTree,
    patch_digest: sha256(patch),
    patch_size: patch.length,
    changed_paths: changedPaths,
    client_version: policy.minimumClientVersion,
    completed_at: "2026-09-15T00:00:00Z",
    checks: ["source-identity", "canonical-patch", "edit-surface",
      "zero-net-new-executable-tokens", "protected-test-regions"]
      .map((name) => ({ name, outcome: "passed" })),
    violations: [],
    uploaded: false,
    ...overrides,
  };
  return { ...body, receipt_digest: sha256(`${canonical(body)}\n`) };
}

function stagedFixturePatch(filePath) {
  const baseline = STAGED_PUBLIC_PREFLIGHT_BASE[filePath];
  const lines = baseline.slice(0, -1).split("\n");
  const line = lines.findIndex((value, index) =>
    index > 0 && /^use .+;$/u.test(value.trim())) + 1;
  assert.ok(line > 0, `missing simple use statement in ${filePath}`);
  return validPatch({
    filePath,
    line,
    replacement: `${lines[line - 1]} // staged fixture`,
    policy: STAGED_PUBLIC_PREFLIGHT,
    baselineMap: STAGED_PUBLIC_PREFLIGHT_BASE,
  });
}

function stagedPatchFor(paths) {
  return Buffer.concat([...paths].sort().map(stagedFixturePatch));
}

function insertBeforeTestPatch(attribute, filePath = path) {
  const baseline = PUBLIC_PREFLIGHT_BASE[filePath];
  const baseLines = baseline.slice(0, -1).split("\n");
  const position = baseLines.indexOf("#[cfg(test)]");
  assert.ok(position > 0);
  const added = attribute.split("\n");
  const candidateLines = [...baseLines];
  candidateLines.splice(position, 0, ...added);
  const candidate = `${candidateLines.join("\n")}\n`;
  const body = [` ${baseLines[position - 1]}`, ...added.map((line) => `+${line}`),
    ` ${baseLines[position]}`];
  return Buffer.from(
    `diff --git a/${filePath} b/${filePath}\n` +
    `index ${PUBLIC_PREFLIGHT.paths[filePath].baseBlob}..${gitBlobDigest(candidate)} 100644\n` +
    `--- a/${filePath}\n+++ b/${filePath}\n` +
    `@@ -${position},2 +${position},${added.length + 2} @@\n${body.join("\n")}\n`,
  );
}

async function expectCode(code, action) {
  await assert.rejects(action, (error) =>
    error instanceof PublicPreflightError && error.code === code);
}

test("accepts exact canonical bytes and derives the changed path", async () => {
  const patch = validPatch();
  const result = await validatePublicPreflight(patch, [path], receipt(patch));
  assert.deepEqual(result.changedPaths, [path]);
  assert.equal(result.patchDigest, sha256(patch));
  assert.equal(result.patchSize, patch.length);
});

test("binds staged validation to the matching four-file baseline", async () => {
  const paths = [
    "crates/stwo/src/prover/backend/simd/fft/mod.rs",
    "crates/stwo/src/prover/backend/simd/m31.rs",
  ];
  const patch = stagedPatchFor(paths);
  const changedPaths = [...paths].sort();
  const result = await validatePublicPreflightForContract(
    patch,
    changedPaths,
    receipt(patch, changedPaths, {}, STAGED_PUBLIC_PREFLIGHT),
    STAGED_PUBLIC_PREFLIGHT_CONTRACT,
  );
  assert.deepEqual(result.changedPaths, changedPaths);
  await expectCode("PREFLIGHT_RECEIPT_INVALID", () => validatePublicPreflight(
    patch,
    changedPaths,
    receipt(patch, changedPaths, {}, STAGED_PUBLIC_PREFLIGHT),
  ));
});

test("accepts staged three-file and four-file canonical patches", async () => {
  const paths = Object.keys(STAGED_PUBLIC_PREFLIGHT.paths).sort();
  for (const changedPaths of [paths.slice(0, 3), paths]) {
    const patch = stagedPatchFor(changedPaths);
    const result = await validatePublicPreflightForContract(
      patch,
      changedPaths,
      receipt(patch, changedPaths, {}, STAGED_PUBLIC_PREFLIGHT),
      STAGED_PUBLIC_PREFLIGHT_CONTRACT,
    );
    assert.deepEqual(result.changedPaths, changedPaths);
  }
});

test("staged deferred-output policy rejects net-new detached work", async () => {
  const filePath = "crates/stwo/src/prover/backend/simd/fft/mod.rs";
  const baseline = STAGED_PUBLIC_PREFLIGHT_BASE[filePath];
  const lines = baseline.slice(0, -1).split("\n");
  const line = lines.findIndex((value, index) =>
    index > 0 && /^use .+;$/u.test(value.trim())) + 1;
  assert.ok(line > 0);
  const patch = validPatch({
    filePath,
    line,
    replacement: `${lines[line - 1]}\nstd::thread::spawn(|| {});`,
    policy: STAGED_PUBLIC_PREFLIGHT,
    baselineMap: STAGED_PUBLIC_PREFLIGHT_BASE,
  });
  await expectCode("EDIT_SURFACE_VIOLATION", () =>
    validatePublicPreflightForContract(
      patch,
      [filePath],
      receipt(patch, [filePath], {}, STAGED_PUBLIC_PREFLIGHT),
      STAGED_PUBLIC_PREFLIGHT_CONTRACT,
    ));
  const rawPatch = validPatch({
    filePath,
    line,
    replacement: `${lines[line - 1]}\nlet _ = r#spawn(|| {});`,
    policy: STAGED_PUBLIC_PREFLIGHT,
    baselineMap: STAGED_PUBLIC_PREFLIGHT_BASE,
  });
  await expectCode("EDIT_SURFACE_VIOLATION", () =>
    validatePublicPreflightForContract(
      rawPatch,
      [filePath],
      receipt(rawPatch, [filePath], {}, STAGED_PUBLIC_PREFLIGHT),
      STAGED_PUBLIC_PREFLIGHT_CONTRACT,
    ));
});

test("rejects context-free patches that the evaluator cannot apply", async () => {
  const patch = validPatch();
  const lines = patch.toString("utf8").split("\n");
  lines[4] = "@@ -10 +10 @@";
  lines.splice(5, 1);
  const noContext = Buffer.from(lines.join("\n"));
  await expectCode("PATCH_INVALID", () => validatePublicPreflight(
    noContext, [path], receipt(noContext),
  ));
});

test("rejects a forged new-file hunk start", async () => {
  const patch = validPatch();
  const forged = Buffer.from(patch.toString("utf8").replace(
    "@@ -9,2 +9,2 @@", "@@ -9,2 +999,2 @@",
  ));
  await expectCode("PATCH_INVALID", () => validatePublicPreflight(
    forged, [path], receipt(forged),
  ));
});

test("receipt identity survives completion time changes", async () => {
  const patch = validPatch();
  const first = await validatePublicPreflight(patch, [path], receipt(patch));
  const second = await validatePublicPreflight(patch, [path], receipt(patch, [path], {
    completed_at: "2026-09-15T00:00:01Z",
  }));
  assert.notEqual(first.receiptDigest, second.receiptDigest);
  assert.equal(first.receiptIdentityDigest, second.receiptIdentityDigest);
});

test("validates the receipt before evaluating a hostile patch", async () => {
  const bad = validPatch({ replacement: "unsafe { work() }" });
  await expectCode("PREFLIGHT_RECEIPT_INVALID", () => validatePublicPreflight(
    bad, [path], { ...receipt(bad), status: "FORGED" },
  ));
});

test("rejects client path lies, wrong bases, modes and malformed hunks", async () => {
  const patch = validPatch();
  await expectCode("PREFLIGHT_RECEIPT_INVALID", () =>
    validatePublicPreflight(patch, ["other.rs"], receipt(patch)));
  for (const bad of [
    validPatch({ oldBlob: "b".repeat(40) }),
    validPatch({ mode: "100755" }),
    validPatch({ hunk: "@@ -10,2 +10,3 @@\n context\n-old\n+new" }),
  ]) {
    await expectCode("PATCH_INVALID", () =>
      validatePublicPreflight(bad, [path], receipt(bad)));
  }
});

test("rejects protected tests and net-new executable safety markers", async () => {
  for (const bad of [
    validPatch({ line: 528, replacement: "    // protected fixture" }),
    validPatch({ replacement: "unsafe { work() }" }),
    validPatch({ replacement: "#[target_feature(enable = \"avx2\")]" }),
  ]) {
    await expectCode("EDIT_SURFACE_VIOLATION", () =>
      validatePublicPreflight(bad, [path], receipt(bad)));
  }
});

test("ignores unchanged hunk context at a protected-region boundary", async () => {
  const patch = contextualPatch(525, "    let fixture = 1;");
  const result = await validatePublicPreflight(patch, [path], receipt(patch));
  assert.equal(result.patchDigest, sha256(patch));
});

test("rejects attributes attached before either owned test module", async () => {
  for (const filePath of Object.keys(PUBLIC_PREFLIGHT.paths)) {
    for (const attribute of ["#[cfg(any())]", "#[cfg(\nany()\n)]",
      "#[cfg_attr(all(), cfg(any()))]",
      "#[cfg(any())]\n/* bridge /* nested */ comment */"]) {
      const patch = insertBeforeTestPatch(attribute, filePath);
      await expectCode("EDIT_SURFACE_VIOLATION", () =>
        validatePublicPreflight(patch, [filePath], receipt(patch, [filePath])));
    }
    const comment = insertBeforeTestPatch("// harmless boundary comment", filePath);
    assert.equal((await validatePublicPreflight(comment, [filePath],
      receipt(comment, [filePath]))).patchDigest, sha256(comment));
  }
  const replacedBlank = contextualPatch(527, "#[cfg(any())]");
  await expectCode("EDIT_SURFACE_VIOLATION", () =>
    validatePublicPreflight(replacedBlank, [path], receipt(replacedBlank)));
});

test("rejects repeated protected markers within the byte ceiling", async () => {
  for (const filePath of Object.keys(PUBLIC_PREFLIGHT.paths)) {
    for (const count of [5_000, 10_000, 18_000]) {
      const patch = insertBeforeTestPatch("#[cfg(test)]\n".repeat(count).trimEnd(), filePath);
      assert.ok(patch.length < 262144);
      await expectCode("EDIT_SURFACE_VIOLATION", () =>
        validatePublicPreflight(patch, [filePath], receipt(patch, [filePath])));
    }
  }
});

test("repeats the client diff whitespace gate before storage", async () => {
  for (const bad of [
    validPatch({ replacement: "    let value = 1; " }),
    validPatch({ replacement: " \tlet value = 1;" }),
    validPatch({ replacement: "\t \tlet value = 1;" }),
    validPatch({ replacement: "++value; " }),
  ]) {
    await expectCode("PATCH_WHITESPACE_ERROR", () =>
      validatePublicPreflight(bad, [path], receipt(bad)));
  }
});

test("matches Git conflict-marker checks for parsed additions in both files", async () => {
  for (const filePath of Object.keys(PUBLIC_PREFLIGHT_BASE)) {
    for (const marker of ["<", ">", "=", "|"]) {
      for (const suffix of ["", " HEAD", "\tHEAD", "\vHEAD", "\fHEAD"]) {
        const patch = validPatch({ filePath, replacement: marker.repeat(7) + suffix });
        await expectCode("PATCH_WHITESPACE_ERROR", () =>
          validatePublicPreflight(patch, [filePath], receipt(patch, [filePath])));
      }
      for (const replacement of [marker.repeat(6) + " HEAD", marker.repeat(8) + " HEAD",
        marker.repeat(7) + "HEAD", "// " + marker.repeat(7) + " HEAD",
        'const TEXT: &str = "' + marker.repeat(7) + ' HEAD";']) {
        const patch = validPatch({ filePath, replacement });
        assert.equal((await validatePublicPreflight(patch, [filePath],
          receipt(patch, [filePath]))).patchDigest, sha256(patch));
      }
    }
  }
});

test("rejects inner attributes that can suppress all owned test discovery", async () => {
  for (const baseline of Object.values(PUBLIC_PREFLIGHT_BASE)) {
    assert.doesNotMatch(baseline, /#!\[cfg(?:_attr)?\(/u);
  }
  for (const filePath of Object.keys(PUBLIC_PREFLIGHT_BASE)) for (const replacement of [
    "#![cfg(not(test))]", "#![cfg_attr(test, cfg(any()))]",
    "# ! /* trivia */ [r#cfg\n(not(test))]",
    "#![r#cfg_attr(test, cfg(any()))]",
  ]) {
    const patch = validPatch({ filePath, line: 2, replacement });
    await expectCode("EDIT_SURFACE_VIOLATION", () =>
      validatePublicPreflight(patch, [filePath], receipt(patch, [filePath])));
  }
  for (const replacement of ["#![allow(dead_code)]", "// #![cfg(not(test))]",
    'const TEXT: &str = "#![cfg(not(test))]";']) {
    const patch = validPatch({ line: 2, replacement });
    assert.equal((await validatePublicPreflight(patch, [path], receipt(patch))).patchDigest,
      sha256(patch));
  }
});

test("uses complete Rust lexical state instead of changed-line substring checks", async () => {
  for (const patch of [
    validPatch({ replacement: "    // unsafe target_feature( fixture" }),
    validPatch({ replacement: "    const FIXTURE: &str = r###\"unsafe target_feature(\"###;" }),
    validPatch({ replacement: "    const FIXTURE: &[u8] = b\"unsafe target_feature(\";" }),
    validPatch({ replacement: String.raw`    let x = b"unsafe\"bar";` }),
    validPatch({ replacement: String.raw`    let x = br#"unsafe\"bar"#;` }),
    validPatch({ replacement: "    const FIXTURE: char = 'u'; // unsafe" }),
    validPatch({ replacement: "    let r#unsafe = value;" }),
    validPatch({ replacement: "    let unsafe\u00e9 = value;" }),
    validPatch({ replacement: "    let \u03bbunsafe = value;" }),
    validPatch({ replacement: "    let unsafe\u0301 = value;" }),
    validPatch({ replacement: "    let a\u0301unsafe = value;" }),
    validPatch({ replacement: "    let unsafe\u{10400} = value;" }),
    validPatch({ replacement: "    let \u{10400}unsafe = value;" }),
    validPatch({ replacement: "    // still a comment\u0085unsafe {}" }),
    validPatch({ replacement: "    // still a comment\u2028unsafe {}\u2028@@ -528,5 +528,5 @@" }),
    validPatch({ replacement: "    // still a comment\u2029unsafe {}" }),
    validPatch({ replacement: "    /* outer /* unsafe */ target_feature( */" }),
    validPatch({ replacement: "    uns/**/afe" }),
    validPatch({ replacement: '    target_/**/feature(enable="avx2")' }),
  ]) {
    const result = await validatePublicPreflight(patch, [path], receipt(patch));
    assert.equal(result.patchDigest, sha256(patch));
  }
  for (const replacement of [
    "unsafe\n{ work() }",
    "unsafe fn work() {}",
    "unsafe/**/fn work() {}",
    "unsafe/* outer /* nested */ end */fn work() {}",
    "unsafe/* first\nsecond */fn work() {}",
    '#[target_feature/**/(enable="avx2")] fn work() {}',
    "unsafe impl Trait for Value {}",
    "unsafe extern \"C\" { fn work(); }",
    "unsafe trait Work {}",
    "let r#unsafe = value; unsafe { work() }",
    "let unsafe\u0301 = value; unsafe { work() }",
    "unsafe\u200d { work() }",
    "// still a comment\u2028unsafe {}\nunsafe { work() }",
    '#[r#target_feature(enable="avx2")] fn x() {}',
    "#[cfg_attr(any(), target_feature\n(enable = \"avx2\"))]",
    "fn run<'a>() { unsafe { work() } }",
    "/* outer /* inner */ \" */ unsafe { work() }",
    String.raw`let x = b"foo\"bar"; unsafe { work() }`,
    String.raw`let x = br#"unsafe\"bar"#; unsafe { work() }`,
    'let x = b"foo\\\n"; unsafe { work() }',
    'let x = "foo\\\n"; unsafe { work() }',
    'let x = b"foo\\\n"; #[target_feature\n(enable="avx2")] fn x() {}',
  ]) {
    const patch = validPatch({ replacement });
    try {
      await validatePublicPreflight(patch, [path], receipt(patch));
      assert.fail(`accepted executable marker: ${replacement}`);
    } catch (error) {
      assert.equal(error.code, "EDIT_SURFACE_VIOLATION", replacement);
    }
  }
});

test("rejects a receipt-backed patch containing a bare carriage return", async () => {
  const patch = validPatch({ replacement: "    let value = 1\r + 2;" });
  await expectCode("PATCH_INVALID", () =>
    validatePublicPreflight(patch, [path], receipt(patch)));
});

test("rejects forged receipts and noncanonical byte framing", async () => {
  const patch = validPatch();
  const forged = { ...receipt(patch), base_tree: "f".repeat(40) };
  await expectCode("PREFLIGHT_RECEIPT_INVALID", () =>
    validatePublicPreflight(patch, [path], forged));
  const noNewline = patch.subarray(0, patch.length - 1);
  await expectCode("PATCH_INVALID", () =>
    validatePublicPreflight(noNewline, [path], receipt(noNewline)));
  const gitNoFinalNewline = Buffer.from(
    `${patch.toString("utf8")}\\ No newline at end of file\n`,
  );
  await expectCode("PATCH_INVALID", () =>
    validatePublicPreflight(
      gitNoFinalNewline, [path], receipt(gitNoFinalNewline),
    ));
  await expectCode("PREFLIGHT_RECEIPT_INVALID", () =>
    validatePublicPreflight(patch, [path], receipt(patch, [path], {
      client_version: "1.3.9",
    })));
  const extra = receipt(patch);
  extra.unreviewed_claim = true;
  await expectCode("PREFLIGHT_RECEIPT_INVALID", () =>
    validatePublicPreflight(patch, [path], extra));
});
