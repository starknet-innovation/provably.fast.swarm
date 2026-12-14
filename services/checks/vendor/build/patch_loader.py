"""The three edits the checks Worker needs in MicroPython's generated loader (micropython.mjs).

1. workerd reports process.versions.node, so the loader would take its Node path and try to
   load files; the sandbox is never Node.
2. loadMicroPython() passes the caller's instantiateWasm and onAbort through to Emscripten: the
   Worker instantiates its bundled module itself (workerd compiles no wasm at run time) and wraps
   the imports before anything runs, and learns of an abort that happens while a program resumes
   from a timer, where no caller's try would see it.
3. runPython() runs as an Asyncify call and returns a promise: the garbage collector scans the
   stack through emscripten_scan_registers, which unwinds and resumes the program, and a plain
   ccall would abort the first time a program needs a collection.

Usage: python3 patch_loader.py GENERATED.mjs PATCHED.mjs. Each edit must apply exactly once.
"""
import re
import sys

# Emscripten writes this line with either quote, depending on the optimization level.
NODE_CHECK = re.compile(r"var ENVIRONMENT_IS_NODE = globalThis\.process\?\.versions\?\.node && "
                        r"globalThis\.process\?\.type != (['\"])renderer\1;")

EDITS = [
    ("    Module.locateFile = (path, scriptDirectory) =>\n        url || scriptDirectory + path;\n",
     "    Module.locateFile = (path, scriptDirectory) =>\n        url || scriptDirectory + path;\n"
     "    for (const hook of [\"instantiateWasm\", \"onAbort\"]) {\n"
     "        if (options && options[hook]) Module[hook] = options[hook];\n"
     "    }\n"),
    ("""            Module.ccall(
                "mp_js_do_exec",
                "number",
                ["pointer", "number", "pointer"],
                [buf, len, value],
            );
            Module._free(buf);
            return proxy_convert_mp_to_js_obj_jsside_with_free(value);""",
     """            const done = Module.ccall(
                "mp_js_do_exec",
                "number",
                ["pointer", "number", "pointer"],
                [buf, len, value],
                { async: true },
            );
            return Promise.resolve(done).then(() => {
                Module._free(buf);
                return proxy_convert_mp_to_js_obj_jsside_with_free(value);
            });"""),
]


def main(source: str, target: str) -> None:
    text, count = NODE_CHECK.subn("var ENVIRONMENT_IS_NODE = false;", open(source, encoding="utf-8").read())
    if count != 1:
        sys.exit("loader edit does not apply exactly once: ENVIRONMENT_IS_NODE")
    for old, new in EDITS:
        if text.count(old) != 1:
            sys.exit(f"loader edit does not apply exactly once: {old[:60]!r}")
        text = text.replace(old, new)
    with open(target, "w", encoding="utf-8") as stream:
        stream.write(text)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
