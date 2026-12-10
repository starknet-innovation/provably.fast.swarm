// The checks Worker's sandbox (services/checks/runner.js) on the vendored interpreter: programs
// compute and answer, garbage is collected during a run, and every way out (JavaScript, the
// network, the filesystem, memory past the heap, endless loops, other runs) is closed. The
// platform's gate runs it beside programs.test.mjs.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { LIMITS, runProgram } = await import("../../checks/runner.js");

const wasm = await WebAssembly.compile(await readFile(new URL("../../checks/vendor/micropython.wasm", import.meta.url)));
const run = (source, input = "null", entry = "check") => runProgram({ wasm, source, entry, input });

test("a check scores a candidate", async () => {
  const outcome = await run(
    "def check(c):\n    return {'valid': sum(c['xs']) == c['total'], 'score': len(c['xs'])}\n",
    JSON.stringify({ xs: [1, 2, 3], total: 6 }));
  const { steps, ...rest } = outcome;
  assert.deepEqual(rest, { status: "OK", result: { valid: true, score: 3 }, stdout: "" });
  // The VM steps are deterministic: the same program on the same input always takes as many.
  assert.ok(Number.isSafeInteger(steps) && steps >= 0);
  const again = await run("def check(c):\n    return {'valid': sum(c['xs']) == c['total'], 'score': len(c['xs'])}\n",
    JSON.stringify({ xs: [1, 2, 3], total: 6 }));
  assert.equal(again.steps, steps);
});

test("a bare bool is a verdict without a score", async () => {
  assert.deepEqual((await run("def check(c):\n    return c > 2\n", "1")).result, { valid: false, score: null });
});

test("an operator answers with any JSON, and big integers compute exactly", async () => {
  const outcome = await run("def operate(q):\n    return {'pow': str(pow(3, q, 2**127 - 1)), 'q': q}\n", "100", "operate");
  assert.equal(outcome.status, "OK");
  assert.equal(outcome.result.pow, (3n ** 100n % (2n ** 127n - 1n)).toString());
});

test("printing is captured and capped", async () => {
  const outcome = await run("print('hello')\nprint('x' * 20000)\ndef check(c):\n    return True\n");
  assert.equal(outcome.status, "OK");
  assert.ok(outcome.stdout.startsWith("hello\n"));
  assert.ok(outcome.stdout.endsWith("[output cut]"));
  assert.ok(outcome.stdout.length < LIMITS.stdoutBytes + 32);
});

test("errors are reported, not thrown", async () => {
  const raised = await run("def check(c):\n    raise ValueError('bad candidate')\n");
  assert.equal(raised.status, "ERROR");
  assert.match(raised.error, /ValueError: bad candidate/);
  assert.match((await run("x = 1\n")).error, /NameError/);
  assert.match((await run("def check(c):\n    return {'valid': 1}\n")).error, /must return/);
  assert.match((await run("def check(c):\n    return {'valid': True, 'score': 'high'}\n")).error, /finite number/);
  assert.match((await run("def check(:\n")).error, /SyntaxError/);
});

test("JavaScript is out of reach", async () => {
  for (const source of [
    "import js\njs.fetch\n",
    "import js\njs.globalThis\n",
    "import js\njs['fetch']\n",
    "import js\ndir(js)\n",
    "import js\njs.Object\n",
    "import jsffi\njsffi.to_js([1, 2])\n",
    "import jsffi\njsffi.create_proxy(lambda: 1)\n",
    "import js\ntry:\n    js.fetch\nexcept BaseException:\n    pass\ndef check(c):\n    return True\n",
  ]) {
    const outcome = await run(source);
    assert.equal(outcome.status, "ERROR", source);
    assert.match(outcome.error, /ImportError: no module named '(js|jsffi|asyncio)'/, source);
  }
});

test("the filesystem is read-only and runs share nothing", async () => {
  const write = await run("open('/tmp-note', 'w').write('x')\n");
  assert.equal(write.status, "ERROR");
  assert.match(write.error, /OSError/);
  await run("import sys\nsys.modules['shared'] = 1\nmarker = 42\ndef check(c):\n    return True\n");
  const later = await run("import sys\ndef check(c):\n    return {'valid': 'shared' not in sys.modules and 'marker' not in globals(), 'score': None}\n");
  assert.deepEqual(later.result, { valid: true, score: null });
});

test("memory is capped, however it is allocated", async () => {
  for (const source of ["x = bytearray(96 * 1024 * 1024)\n",
    "xs = []\nfor i in range(120):\n    xs.append(bytearray(1024 * 1024))\n"]) {
    const outcome = await run(source);
    assert.equal(outcome.status, "ERROR", source);
    assert.match(outcome.error, /MemoryError|memory cap/, source);
  }
});

test("garbage is collected during a run, so allocation-heavy loops run to the end", async () => {
  // Three million multiplications of 31-bit numbers allocate several hundred MiB of big integers
  // in all, many times the heap.
  const outcome = await run("def operate(q):\n    p = 2**31 - 1\n    a = 1\n    for i in range(q):\n        a = a * 48271 % p\n    return a\n",
    "3000000", "operate");
  assert.equal(outcome.status, "OK", outcome.error);
  let expected = 1n;
  for (let base = 48271n, e = 3_000_000n, p = 2n ** 31n - 1n; e > 0n; e >>= 1n, base = base * base % p) {
    if (e & 1n) expected = expected * base % p;
  }
  assert.equal(outcome.result, Number(expected));
});

test("an endless loop stops at the step budget, even one that catches the interrupt", async () => {
  for (const source of ["while True:\n    pass\n",
    "while True:\n    try:\n        while True:\n            pass\n    except BaseException:\n        pass\n"]) {
    const started = performance.now();
    const outcome = await run(source);
    assert.equal(outcome.status, "ERROR", source);
    assert.match(outcome.error, /took more than \d+ steps/, source);
    assert.ok(performance.now() - started < 15_000, source);
  }
});

test("runs started together each get their own interpreter and input", async () => {
  const echo = "def operate(q):\n    return [q, sum(range(q * 1000))]\n";
  const results = await Promise.all(Array.from({ length: 8 }, (_, i) => run(echo, String(i + 1), "operate")));
  assert.deepEqual(results.map((outcome) => outcome.result),
    Array.from({ length: 8 }, (_, i) => [i + 1, ((i + 1) * 1000) * ((i + 1) * 1000 - 1) / 2]));
});

test("randomness is the same in every run", async () => {
  const draw = "import random\ndef operate(q):\n    return [random.getrandbits(30) for _ in range(4)]\n";
  const first = await run(draw, "null", "operate");
  assert.equal(first.status, "OK");
  assert.deepEqual((await run(draw, "null", "operate")).result, first.result);
});

test("deep recursion fails as a Python error", async () => {
  const outcome = await run("def f(n):\n    return f(n + 1)\nf(0)\n");
  assert.equal(outcome.status, "ERROR");
  assert.match(outcome.error, /RuntimeError|recursion|pystack/i);
});
