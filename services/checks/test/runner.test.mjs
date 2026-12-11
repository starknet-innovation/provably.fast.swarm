// Deterministic clock and sleep-handling tests for services/checks/runner.js.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { runProgram } = await import("../runner.js");

const wasm = await WebAssembly.compile(await readFile(new URL("../vendor/micropython.wasm", import.meta.url)));

test("time.time() is deterministic 0 across calls and runs", async () => {
  const source = [
    "import time",
    "def operate(q):",
    "    t0 = time.time()",
    "    s = sum(range(20000))",
    "    t1 = time.time()",
    "    return {'t0': t0, 't1': t1, 's': s}",
    "",
  ].join("\n");
  const first = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(first.status, "OK", first.error);
  assert.equal(first.result.t0, 0);
  assert.equal(first.result.t1, 0);
  await new Promise((resolve) => setTimeout(resolve, 15));
  const second = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(second.status, "OK", second.error);
  assert.deepEqual(second.result, first.result);
});

test("time.sleep(0.005) completes deterministically instead of stalling", async () => {
  const source = [
    "import time",
    "def operate(q):",
    "    a = time.ticks_ms()",
    "    time.sleep(0.005)",
    "    b = time.ticks_ms()",
    "    return {'a': a, 'b': b, 'diff': time.ticks_diff(b, a), 'wall': time.time()}",
    "",
  ].join("\n");
  const first = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(first.status, "OK", first.error);
  assert.equal(first.result.wall, 0);
  assert.ok(first.result.diff >= 5, `expected monotonic tick progress >= 5, got ${first.result.diff}`);
  const second = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(second.status, "OK", second.error);
  assert.deepEqual(second.result, first.result);
  assert.equal(second.steps, first.steps);
});

test("time.sleep(100000) aborts cleanly with a step-limit refusal", async () => {
  const source = [
    "import time",
    "def operate(q):",
    "    time.sleep(100000)",
    "    return True",
    "",
  ].join("\n");
  const started = performance.now();
  const outcome = await runProgram({ wasm, source, entry: "operate", input: "null" });
  assert.equal(outcome.status, "ERROR");
  assert.match(outcome.error, /took more than \d+ steps/);
  assert.ok(performance.now() - started < 15_000, `sleep(100000) took too long: ${performance.now() - started} ms`);
});
