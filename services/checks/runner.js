// Runs one agent-written Python program on one input, in a fresh MicroPython interpreter compiled to
// WebAssembly, with no way out of it.
//
// The interpreter is built without MicroPython's JavaScript modules (vendor/build: MICROPY_PY_JS
// and MICROPY_PY_JSFFI off), so Python has no name for anything in JavaScript. Its proxy layer
// still imports the bridge functions the loader uses, so once the interpreter is loaded and the
// input is set, each of those imports is replaced by one that throws before touching anything; an
// import nobody reviewed stops the load. The filesystem (in memory, per interpreter) turns
// read-only, randomness comes from a fixed seed, the VM's periodic hook counts steps against a
// budget, and the WebAssembly memory has a cap. What is left is deterministic computation: no
// network, no host objects, no state shared with another run. The garbage collector runs during a
// program, so memory is bounded by live data, not by how much a run allocates; CPU spent outside
// the VM loop (one huge builtin call) is bounded by the Worker's limit.
import { loadMicroPython } from "./vendor/micropython.mjs";

export const LIMITS = {
  heapBytes: 32 * 1024 * 1024,
  // The interpreter's whole WebAssembly memory, a backstop behind the fixed heap.
  memoryBytes: 96 * 1024 * 1024,
  pystackWords: 64 * 1024,
  // VM hook calls (one per ten loop iterations or returns) a run may make.
  steps: 25_000_000,
  sourceBytes: 65_536,
  inputBytes: 1_048_576,
  outputBytes: 8_192,
  stdoutBytes: 8_192,
  errorChars: 2_000,
};

// The bridge imports behind JavaScript proxies: attribute and item access, calls, construction,
// iteration, promises and conversions. proxy_js_free_obj only drops a table entry and stays.
const BRIDGE = new Set([
  "call0", "call0_kwarg", "call1", "call2", "calln", "calln_kwarg", "create_promise", "has_attr",
  "js_check_existing", "js_get_error_info", "js_get_iter", "js_iter_next", "js_reflect_construct",
  "js_subscr_load", "js_subscr_store", "js_then_continue", "js_then_reject", "js_then_resolve",
  "lookup_attr", "store_attr",
]);
// Filesystem calls that create, change or remove files. Refused with EROFS once sealed, so a
// program cannot grow memory outside its heap through the in-memory filesystem.
const WRITES = new Set(["__syscall_mkdirat", "__syscall_renameat", "__syscall_rmdir", "__syscall_unlinkat"]);
const O_WRITE = 1 | 2 | 64 | 512; // O_WRONLY | O_RDWR | O_CREAT | O_TRUNC
const EROFS = 69;
// Every import the vendored wasm declares, all reviewed (WebAssembly.Module.imports is checked
// against this list at every load).
const KNOWN = new Set([...BRIDGE, ...WRITES, "proxy_js_free_obj",
  "__syscall_chdir", "__syscall_fstat64", "__syscall_getcwd", "__syscall_getdents64", "__syscall_lstat64",
  "__syscall_newfstatat", "__syscall_openat", "__syscall_poll", "__syscall_poll_nonblocking",
  "__syscall_stat64", "__syscall_statfs64", "_abort_js", "_emscripten_throw_longjmp",
  "emscripten_resize_heap", "emscripten_scan_registers", "fd_close", "fd_read", "fd_seek", "fd_sync",
  "fd_write", "invoke_i", "invoke_ii", "invoke_iii", "invoke_iiii", "invoke_iiiii", "invoke_iiiiii",
  "invoke_v", "invoke_vi", "invoke_vii", "invoke_viii", "invoke_viiii", "mp_js_hook", "mp_js_random_u32",
  "mp_js_ticks_ms", "mp_js_time_ms"]);

export class BridgeRefused extends Error {}
export class StepLimit extends Error {}
// A program that ran but returned something the contract does not allow.
class BadResult extends Error {}
const stepMessage = () => `the run took more than ${LIMITS.steps * 10} steps (loop iterations and returns)`;

function tickStep(state) {
  if (!state.sealed || ++state.steps <= LIMITS.steps) return;
  state.stepped = true;
  if (state.steps > LIMITS.steps + 100_000) throw new StepLimit(stepMessage());
  state.interrupt();
}

function wrap(name, original, state) {
  if (BRIDGE.has(name)) {
    return (...args) => {
      if (state.sealed) throw new BridgeRefused("programs cannot reach JavaScript");
      return original(...args);
    };
  }
  if (WRITES.has(name)) return (...args) => (state.sealed ? -EROFS : original(...args));
  if (name === "__syscall_openat") {
    return (dirfd, path, flags, varargs) =>
      (state.sealed && (flags & O_WRITE) ? -EROFS : original(dirfd, path, flags, varargs));
  }
  if (name === "proxy_js_free_obj") return (...args) => (state.sealed ? undefined : original(...args));
  if (name === "emscripten_resize_heap") {
    // Refused growth makes malloc fail, which MicroPython raises as MemoryError.
    return (requested) => (state.sealed && requested >>> 0 > LIMITS.memoryBytes ? 0 : original(requested));
  }
  if (name === "mp_js_hook") {
    // The loader's hook only polls Node's stdin for Ctrl-C; here it counts steps. Past the budget
    // it schedules a KeyboardInterrupt, which unwinds the program as a Python exception (a thrown
    // JavaScript error would escape from a run resumed by the garbage collector's timer); a
    // program that keeps catching it is stopped outright a little later.
    return () => tickStep(state);
  }
  if (name === "mp_js_random_u32") {
    // xorshift32 from a fixed seed: the same program on the same input draws the same numbers.
    return () => {
      if (!state.sealed) return original();
      state.random ^= state.random << 13; state.random ^= state.random >>> 17; state.random ^= state.random << 5;
      return state.random >>> 0;
    };
  }
  if (name === "mp_js_time_ms") {
    // Fixed wall clock once sealed: time.time() cannot leak host wall-clock time.
    return () => (state.sealed ? 0 : original());
  }
  if (name === "mp_js_ticks_ms") {
    // Deterministic monotonic tick counter once sealed: each poll counts against the step budget
    // and advances by 1 ms, so short sleeps finish cleanly while huge sleeps hit StepLimit.
    return () => {
      if (!state.sealed) return original();
      tickStep(state);
      state.ticks = (state.ticks + 1) | 0;
      return state.ticks;
    };
  }
  return original;
}

function seal(wasm, imports, state) {
  for (const { module, name } of WebAssembly.Module.imports(wasm)) {
    if (!KNOWN.has(name)) throw new Error(`unreviewed MicroPython import ${module}.${name}`);
  }
  for (const namespace of new Set(Object.values(imports))) {
    for (const name of Object.keys(namespace)) namespace[name] = wrap(name, namespace[name], state);
  }
}

// Entry functions a program defines: check(candidate) -> {valid, score} for a claim contract, and
// operate(query) -> any JSON for an operator that answers queries.
const ENTRIES = new Set(["check", "operate"]);

// The collection at the end leaves the heap with room, so reading the output back (a call that may
// allocate, outside the asynchronous run) never needs one.
const EPILOGUE = (entry) => "import json as __pf_json\n"
  + `__pf_output = __pf_json.dumps(${entry}(__pf_json.loads(__pf_input)))\n`
  + "import gc as __pf_gc\n__pf_gc.collect()\n";

function trimError(error) {
  const text = error instanceof BridgeRefused || error instanceof StepLimit || error instanceof BadResult
    ? error.message
    : error && error.name === "PythonError" ? String(error.message).trim()
      : `the interpreter stopped: ${String(error && error.message || error)}`;
  return text.length > LIMITS.errorChars ? "…" + text.slice(-LIMITS.errorChars) : text;
}

// What a check returns, normalized: a bare bool, or {valid, score} with a finite score or none.
function checkResult(value) {
  if (typeof value === "boolean") return { valid: value, score: null };
  if (value === null || typeof value !== "object" || Array.isArray(value) || typeof value.valid !== "boolean") {
    throw new BadResult("check() must return True, False or {\"valid\": bool, \"score\": number}");
  }
  const score = value.score === undefined || value.score === null ? null : value.score;
  if (score !== null && (typeof score !== "number" || !Number.isFinite(score))) {
    throw new BadResult("score must be a finite number or None");
  }
  return { valid: value.valid, score };
}

// Run `source` and then entry(json.loads(input)). The result is {status: "OK", result} or
// {status: "ERROR", error}, with what the program printed (capped) in `stdout` and `steps`, the VM
// hook calls the run made (one per ten loop iterations or returns): the same program on the same
// input always takes the same number, whatever machine runs it. UNAVAILABLE when the interpreter
// could not start, before the program ran.
//
// One run at a time per isolate: the loader keeps the current interpreter in globals
// (globalThis.Module and its proxy tables), so two runs whose loads interleaved at an await could
// read and write each other's memory. Runs are CPU-bound and the isolate is single-threaded, so
// the queue costs nothing.
let queue = Promise.resolve();
export function runProgram(args) {
  const run = queue.then(() => runAlone(args));
  queue = run.catch(() => {});
  return run;
}

async function runAlone({ wasm, source, entry, input }) {
  if (!ENTRIES.has(entry)) throw new Error("entry must be check or operate");
  const stdout = new Uint8Array(LIMITS.stdoutBytes);
  let written = 0;
  let truncated = false;
  const write = (byte) => {
    if (written < stdout.length) stdout[written++] = byte[0];
    else truncated = true;
  };
  const printed = () => new TextDecoder().decode(stdout.subarray(0, written)) + (truncated ? "\n[output cut]" : "");
  const state = { sealed: false, random: 0x9e3779b9 | 0, steps: 0, stepped: false, ticks: 0, interrupt: null };
  // An abort while the program resumes from the collector's timer reaches no caller's try; the
  // loader reports it through onAbort, and the run races it.
  let aborted;
  const abort = new Promise((resolve, reject) => { aborted = reject; });
  abort.catch(() => {});
  let mp;
  try {
    mp = await loadMicroPython({
      heapsize: LIMITS.heapBytes, pystack: LIMITS.pystackWords, linebuffer: false,
      stdout: write, stderr: write,
      onAbort: (what) => aborted(new Error(`the interpreter stopped: ${String(what)}`)),
      instantiateWasm(imports, done) {
        seal(wasm, imports, state);
        WebAssembly.instantiate(wasm, imports).then((instance) => done(instance, wasm));
        return {};
      },
    });
    mp.globals.set("__pf_input", input);
    state.interrupt = () => mp._module._mp_sched_keyboard_interrupt();
  } catch (error) {
    // Not the program's doing: nothing ran, so nothing is signed or recorded (service.js).
    return { status: "UNAVAILABLE", error: `the sandbox failed to start: ${String(error && error.message || error)}`, stdout: "" };
  }
  try {
    state.sealed = true;
    await Promise.race([mp.runPython(source), abort]);
    await Promise.race([mp.runPython(EPILOGUE(entry)), abort]);
    const output = mp.globals.get("__pf_output");
    if (typeof output !== "string") throw new BadResult(`${entry}() returned something JSON cannot hold`);
    const tooLarge = new BadResult(`${entry}() returned more than ${LIMITS.outputBytes} bytes of JSON`);
    if (output.length > 4 * LIMITS.outputBytes) throw tooLarge;
    const value = JSON.parse(output);
    const result = entry === "check" ? checkResult(value) : value;
    if (new TextEncoder().encode(JSON.stringify(result)).byteLength > LIMITS.outputBytes) throw tooLarge;
    return { status: "OK", result, steps: state.steps, stdout: printed() };
  } catch (error) {
    return { status: "ERROR", error: state.stepped ? stepMessage() : trimError(error), steps: state.steps,
             stdout: printed() };
  }
}
