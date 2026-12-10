#!/usr/bin/env python3
"""The Lean receipt for one file (docs/LEAN_CHECK.md, "The checker (check.py, version 2)").

    python3 check.py TARGET < Solution.lean  >  receipt JSON on the last line
    python3 check.py LEMMA  < Any.lean       >  the same, for a file that proves no pinned statement

Inside the checker image, with no network:

1. A text pre-check, on the file with comments and strings removed: exactly one top-level
   `theorem solution` whose statement is the template's, and each hole defined once with the
   template's type. It gives clear early errors; it decides nothing on its own.
2. `lake build Solution` as a separate user that can write only the package's build directory.
   Then every process of that user is stopped.
3. Lean decides the statement: `Inspect.lean` (below, checker-owned, importing only `Lean`) loads
   the built modules with `loadExts := false`, so none of the file's code, macros, notation or
   environment extensions run or apply, and compares the type of `solution` and of each hole with
   the template compiled from the pinned source. It collects the axioms by walking the
   declarations themselves.
4. `leanchecker` from the toolchain replays every module of the file in the kernel.

Every Lean step after the build reads only root-owned files: the toolchain, the pinned packages, a
copy of MCAChallenge's build made when the image was built, and a copy of the file's own build
outputs taken after its processes were stopped. With the target LEMMA no statement is compared.
"""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PKG = Path("/opt/lean/pkg")
# MCAChallenge's build outputs, copied when the image was built (Dockerfile); absent in older images.
PINNED_LIB = Path("/opt/lean/pinned/lib/lean")
# Where each job's checker-owned files go (root-owned in the image); the system temp dir otherwise.
JOB_BASE = Path("/opt/lean/job")
# Where the runner may mount a directory for the receipt: one only root can enter, so no code of the
# file (which runs as the build user) can write there. The receipt also ends the output, as before.
RECEIPT_DIR = Path("/opt/lean/out")
# The build and check users. The Dockerfile creates them and alone sets their ids; the checker
# looks them up by name, and None means the image has no such user.
BUILD_USER, CHECK_USER = "leanbuild", "leancheck"
_UIDS = {user.pw_name: user.pw_uid for user in pwd.getpwall()}
BUILD_UID, CHECK_UID = _UIDS.get(BUILD_USER), _UIDS.get(CHECK_USER)
PERMITTED = ["propext", "Quot.sound", "Classical.choice"]
BUILD_SECONDS = int(os.environ.get("LEAN_BUILD_SECONDS", "1800"))
CHECK_SECONDS = int(os.environ.get("LEAN_CHECK_SECONDS", "1800"))
# How long the scan's mark may wait for the file clock to move past the checker's own writes.
MARK_SECONDS = 5
CHECK_VERSION = 2
# The build outputs of one module that importing it can read (.olean parts, and .ir for `module` files).
ARTIFACTS = (".olean", ".olean.server", ".olean.private", ".ir", ".ir.sig")
MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
RESERVED = {"Solution", "Axioms", "MCAChallenge", "Inspect", "PinnedStatement", "Init", "Lean", "Std", "Lake"}
# The most the checker copies of what the build wrote: one file, and all of them together. A real
# module's outputs are far below both; past either the file is refused, not copied.
OUTPUT_FILE_MAX = 512 << 20
OUTPUT_TOTAL_MAX = 2 << 30


class TextError(Exception):
    pass


class OutputError(Exception):
    pass


# ---------------------------------------------------------------- text pre-check: tokens

def _letterlike(c: str) -> bool:
    o = ord(c)
    return ((0x3B1 <= o <= 0x3C9 and o != 0x3BB) or (0x391 <= o <= 0x3A9 and o not in (0x3A0, 0x3A3))
            or 0x3CA <= o <= 0x3FB or 0x1F00 <= o <= 0x1FFE or 0x2100 <= o <= 0x214F or 0x1D49C <= o <= 0x1D59F)


def _id_first(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or c == "_" or _letterlike(c)


def _id_rest(c: str) -> bool:
    o = ord(c)
    return (_id_first(c) or "0" <= c <= "9" or c in "'!?"
            or 0x2080 <= o <= 0x2089 or 0x2090 <= o <= 0x209C or 0x1D62 <= o <= 0x1D6A)


CHAR = re.compile(r"'(?:\\(?:[\\'\"ntr0]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\})|[^\\'\n])'")
RAW = re.compile(r'r(#*)"')
NUMBER = re.compile(r"0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def _block_comment_end(src: str, i: int) -> int:
    depth, j, n = 1, i + 2, len(src)
    while j < n and depth:
        if src.startswith("/-", j):
            depth, j = depth + 1, j + 2
        elif src.startswith("-/", j):
            depth, j = depth - 1, j + 2
        else:
            j += 1
    if depth:
        raise TextError(f"line {src.count(chr(10), 0, i) + 1}: a block comment is never closed")
    return j


def _string_end(src: str, i: int) -> int:
    j, n = i + 1, len(src)
    while j < n:
        if src[j] == "\\":
            j += 2
        elif src[j] == '"':
            return j + 1
        else:
            j += 1
    raise TextError(f"line {src.count(chr(10), 0, i) + 1}: a string is never closed")


def _ident_end(src: str, i: int) -> tuple[str, int]:
    parts, n = [], len(src)
    while True:
        if src[i] == "«":
            j = src.find("»", i + 1)
            if j < 0:
                raise TextError(f"line {src.count(chr(10), 0, i) + 1}: « is never closed")
            parts.append(src[i + 1:j])
            i = j + 1
        else:
            j = i + 1
            while j < n and _id_rest(src[j]):
                j += 1
            parts.append(src[i:j])
            i = j
        if i + 1 < n and src[i] == "." and (_id_first(src[i + 1]) or src[i + 1] == "«"):
            i += 1
            continue
        return ".".join(parts), i


def tokenize(src: str) -> list[tuple[str, str, int]]:
    """Lean tokens as (kind, text, offset), with comments (nested `/- -/`, `--`), string, raw
    string and character literals left out. Kinds: ident, num, cmd (`#eval`), sym."""
    out: list[tuple[str, str, int]] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith("--", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/-", i):
            i = _block_comment_end(src, i)
        elif c == '"':
            i = _string_end(src, i)
        elif c == "r" and RAW.match(src, i) and (i == 0 or not _id_rest(src[i - 1])):
            hashes = RAW.match(src, i).group(1)
            j = src.find('"' + hashes, RAW.match(src, i).end())
            if j < 0:
                raise TextError(f"line {src.count(chr(10), 0, i) + 1}: a raw string is never closed")
            i = j + 1 + len(hashes)
        elif c == "'" and CHAR.match(src, i):
            i = CHAR.match(src, i).end()
        elif _id_first(c) or c == "«":
            text, j = _ident_end(src, i)
            out.append(("ident", text, i))
            i = j
        elif "0" <= c <= "9":
            j = NUMBER.match(src, i).end()
            out.append(("num", src[i:j], i))
            i = j
        elif c == "#" and i + 1 < n and _id_first(src[i + 1]):
            j = i + 1
            while j < n and _id_rest(src[j]):
                j += 1
            out.append(("cmd", src[i:j], i))
            i = j
        elif src.startswith(":=", i):
            out.append(("sym", ":=", i))
            i += 2
        else:
            out.append(("sym", c, i))
            i += 1
    return out


# ---------------------------------------------------------------- text pre-check: declarations

DECL = {"theorem", "lemma", "def", "abbrev", "instance", "opaque", "axiom", "structure", "class",
        "inductive", "example", "irreducible_def"}
MODIFIERS = {"private", "protected", "noncomputable", "unsafe", "partial", "nonrec", "public", "meta"}
OPEN = {"(": ")", "[": "]", "{": "}", "⟨": "⟩", "⦃": "⦄"}
# Commands that run code while the file builds. Refused only where the build cannot be isolated
# (an image without the separate build user); a speed bump there, not a defence. User-defined
# syntax and macros are on the list because a macro can build a `#eval` command without the word.
BUILD_CODE = {"#eval", "#eval!", "run_cmd", "run_elab", "run_meta", "run_tac", "by_elab", "initialize",
              "builtin_initialize", "elab", "elab_rules", "simproc", "dsimproc", "simproc_decl",
              "dsimproc_decl", "implemented_by", "extern", "native_decide", "ofReduceBool", "ofReduceNat",
              "trustCompiler", "skipKernelTC", "command_elab", "term_elab", "unsafe", "evalExpr", "evalConst",
              "macro", "macro_rules", "syntax", "declare_syntax_cat", "test_extern"}
BUILD_CODE_ATTRS = {"init", "tactic", "delab", "norm_num", "positivity", "aesop", "macro", "command_elab",
                    "term_elab", "app_unexpander", "formatter", "parenthesizer", "combinator_formatter",
                    "combinator_parenthesizer"}


def _header_end(toks: list, start: int) -> int | None:
    """Index of the first `:=` at bracket depth 0 after `start`, before the next declaration."""
    depth = 0
    for k in range(start, len(toks)):
        kind, text, _ = toks[k]
        if kind == "sym" and text in OPEN:
            depth += 1
        elif kind == "sym" and text in OPEN.values():
            depth = max(0, depth - 1)
        elif depth == 0 and text == ":=":
            return k
        elif depth == 0 and kind == "ident" and text in DECL:
            return None
    return None


def _modifiers(toks: list, k: int) -> tuple[list[str], list[str]]:
    """The modifiers and attribute names written before the declaration keyword at `k`."""
    mods, attrs, j = [], [], k - 1
    while j >= 0:
        kind, text, _ = toks[j]
        if kind == "ident" and text in MODIFIERS:
            mods.append(text)
            j -= 1
        elif text == "]":
            depth, m = 0, j
            while m >= 0:
                depth += toks[m][1] == "]"
                depth -= toks[m][1] == "["
                if depth == 0:
                    break
                m -= 1
            if m < 1 or toks[m - 1][1] != "@":
                break
            attrs += [t[1] for t in toks[m + 1:j] if t[0] == "ident"]
            j = m - 2
        else:
            break
    return mods, attrs


def declarations(toks: list) -> list[dict]:
    """Every declaration with its keyword, name, scope, modifiers and the tokens up to `:=`."""
    decls, scopes = [], []
    for k, (kind, text, offset) in enumerate(toks):
        if kind != "ident":
            continue
        if text in ("namespace", "section", "mutual"):
            scopes.append(text)
        elif text == "end" and scopes:
            scopes.pop()
        elif text in DECL:
            nxt = toks[k + 1] if k + 1 < len(toks) else ("", "", 0)
            name = nxt[1] if nxt[0] == "ident" and nxt[1] not in DECL else ""
            end = _header_end(toks, k + 1)
            mods, attrs = _modifiers(toks, k)
            decls.append({"keyword": text, "name": name, "index": k, "offset": offset, "end": end,
                          "in_namespace": "namespace" in scopes, "modifiers": mods, "attributes": attrs})
    return decls


def _words(toks: list) -> str:
    return " ".join(t[1] for t in toks)


def line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def imports(toks: list) -> list[str]:
    """The modules the file's header imports: `[public] [meta] import [all] M`, one module each."""
    out, k = [], 0
    while k < len(toks) and toks[k][1] in ("module", "prelude"):
        k += 1
    while k < len(toks) and toks[k][1] in ("import", "public", "meta"):
        if toks[k][1] != "import":
            k += 1
            continue
        k += 1
        if k < len(toks) and toks[k][1] == "all":
            k += 1
        if k < len(toks) and toks[k][0] == "ident":
            out.append(toks[k][1])
            k += 1
    return out


def template_shape(template: str, holes: list[str]) -> dict:
    """The template's statement (tokens up to `:=`) and each hole's type, from the pinned source."""
    toks = tokenize(template)
    decls = declarations(toks)
    sol = next(d for d in decls if d["name"] == "solution" and d["keyword"] == "theorem")
    shape = {"statement": _words(toks[sol["index"]:sol["end"]]), "holes": {},
             "written": re.sub(r"\s+", " ", template[sol["offset"]:toks[sol["end"]][2]]).strip()}
    for hole in holes:
        d = next(d for d in decls if d["name"] == hole and d["keyword"] == "def")
        head = toks[d["index"] + 2:d["end"]]
        typed = len(head) > 1 and head[0][1] == ":"
        shape["holes"][hole] = (_words(head[1:]), re.sub(r"\s+", " ", template[head[1][2]:toks[d["end"]][2]]).strip()) if typed else None
    return shape


def code_at_build(src: str) -> str | None:
    """The first command or attribute that runs code during the build, if any (see BUILD_CODE)."""
    toks = tokenize(src)
    for kind, text, offset in toks:
        if text in BUILD_CODE or (kind == "ident" and text.rsplit(".", 1)[-1] in BUILD_CODE):
            return f"line {line_of(src, offset)}: `{text}` (code that runs while the file builds, or a skipped check)"
    for d in declarations(toks):
        bad = [a for a in d["attributes"] if a in BUILD_CODE_ATTRS or a.startswith("builtin_")]
        if bad:
            return f"line {line_of(src, d['offset'])}: the attribute `@[{bad[0]}]` (code that runs while the file builds)"
    return None


def _root_decls(decls: list, name: str) -> list[dict]:
    return [d for d in decls if d["name"] in (name, "_root_." + name) and (not d["in_namespace"] or d["name"].startswith("_root_."))]


def _check_holes(src: str, toks: list, decls: list, shape: dict) -> tuple[str | None, list[str]]:
    rows = []
    for hole, pinned in shape["holes"].items():
        found = _root_decls(decls, hole)
        if not found:
            return f"the hole `{hole}` is not defined at the top level (`def {hole} : ... := ...`)", []
        if len(found) > 1:
            return f"the hole `{hole}` is declared {len(found)} times", []
        d = found[0]
        where = f"line {line_of(src, d['offset'])}"
        if d["keyword"] != "def" or d["name"] != hole:
            return f"{where}: the hole `{hole}` must be a top-level `def {hole}`", []
        if set(d["modifiers"]) - {"noncomputable"}:
            return f"{where}: the hole `{hole}` must not be {' '.join(d['modifiers'])}", []
        if d["end"] is None:
            return f"{where}: the hole `{hole}` has no `:=`", []
        head = toks[d["index"] + 2:d["end"]]
        got = _words(head[1:]) if head and head[0][1] == ":" else None
        if pinned is not None and got != pinned[0]:
            return f"{where}: the hole `{hole}` must have the template's type: `def {hole} : {pinned[1]} := ...`", []
        stop = next((t[2] for t in toks[d["end"] + 1:] if t[0] == "ident" and (t[1] in DECL or t[1] in MODIFIERS)), len(src))
        value = re.sub(r"\s+", " ", src[toks[d["end"]][2] + 2:stop]).strip()
        rows.append(f"{hole} : {got} := {value[:120]}")
    return None, rows


def text_check(target: str, source: str, template: str | None, holes: list[str], isolated: bool) -> tuple[bool, str, list[str], str]:
    """(ok, detail, holes as written, reason code) for the submitted file, read as Lean tokens."""
    try:
        toks = tokenize(source)
    except TextError as e:
        return False, str(e), [], "STATEMENT_MISMATCH"
    for kind, text, offset in toks:
        if kind == "ident" and text in ("sorry", "admit", "sorryAx", "_root_.sorryAx"):
            return False, f"line {line_of(source, offset)}: the file uses `{text}`", [], "AXIOM_NOT_PERMITTED"
        if kind == "ident" and text == "axiom":
            return False, f"line {line_of(source, offset)}: the file declares an axiom", [], "AXIOM_NOT_PERMITTED"
    if not isolated:
        code = code_at_build(source)
        if code:
            return False, code + " is refused: this checker image cannot isolate the build", [], "BUILD_CODE_REFUSED"
    if template is None:
        return True, "no pinned statement: every declaration in the file is checked", [], ""
    shape = template_shape(template, holes)
    decls = declarations(toks)
    if "MCAChallenge" not in imports(toks):
        return False, "the file must import MCAChallenge", [], "STATEMENT_MISMATCH"
    sols = _root_decls(decls, "solution")
    if len(sols) != 1:
        return False, f"the file must declare `solution` exactly once at the top level, found {len(sols)}", [], "STATEMENT_MISMATCH"
    sol = sols[0]
    where = f"line {line_of(source, sol['offset'])}"
    if sol["keyword"] != "theorem" or sol["name"] != "solution" or sol["modifiers"]:
        return False, f"{where}: write `{shape['written']} := ...` as a plain top-level theorem", [], "STATEMENT_MISMATCH"
    if sol["end"] is None or _words(toks[sol["index"]:sol["end"]]) != shape["statement"]:
        return False, f"{where}: the statement differs from the template: expected `{shape['written']} := ...`", [], "STATEMENT_MISMATCH"
    problem, rows = _check_holes(source, toks, decls, shape)
    if problem:
        return False, problem, [], "STATEMENT_MISMATCH"
    return True, "the statement and the holes match the template, as text", rows, ""


# ---------------------------------------------------------------- the Lean reader (checker-owned)

INSPECT = r'''/-
The Lean half of the receipt checker (research/proven/lean/checker/check.py writes this file and
runs it with `lean --run`). It reads the built modules of a submission without running any of
their code: `importModules` with `loadExts := false` loads only the declarations, so the file's
`initialize` blocks, macros, notation, elaborators, delaborators and environment extensions are
never executed or consulted. This file imports only `Lean`, so nothing the submission defines can
change how this file is read.

  lean --run Inspect.lean target TEMPLATE_OLEAN THEOREM HOLES PARTICIPANTS
  lean --run Inspect.lean lemma - - - PARTICIPANTS

HOLES and PARTICIPANTS are comma-separated names; the first participant is the submitted file's
module. Prints one line, `INSPECT ` followed by JSON.
-/
import Lean

open Lean

namespace LeanReceipt

def names (s : String) : Array Name :=
  if s.isEmpty || s == "-" then #[] else (s.splitOn ",").toArray.map String.toName

def moduleOf (env : Environment) (c : Name) : Option Name :=
  (env.getModuleIdxFor? c).map fun idx => env.header.moduleNames[idx.toNat]!

def findIn (m : ModuleData) (n : Name) : Option ConstantInfo :=
  (m.constNames.findIdx? (· == n)).map fun i => m.constants[i]!

def cut (s : String) (n : Nat) : String :=
  if s.length ≤ n then s else (s.take n).toString ++ "..."

/-- For display only: binder names without hygiene suffixes. -/
partial def tidy : Expr → Expr
  | .lam n t b bi => .lam n.eraseMacroScopes (tidy t) (tidy b) bi
  | .forallE n t b bi => .forallE n.eraseMacroScopes (tidy t) (tidy b) bi
  | .letE n t v b nd => .letE n.eraseMacroScopes (tidy t) (tidy v) (tidy b) nd
  | .app f a => .app (tidy f) (tidy a)
  | .mdata d e => .mdata d (tidy e)
  | .proj s i e => .proj s i (tidy e)
  | e => e

def pretty (e : Expr) (n : Nat) : String := cut (toString (tidy e)) n

/-- The modules `roots` import, directly or not, with the roots themselves. -/
def importClosure (env : Environment) (roots : Array Name) : NameSet := Id.run do
  let mut seen : NameSet := {}
  let mut todo := roots.toList
  repeat
    match todo with
    | [] => break
    | m :: rest =>
      todo := rest
      if seen.contains m then continue
      seen := seen.insert m
      if let some idx := env.getModuleIdx? m then
        for imp in env.header.moduleData[idx.toNat]!.imports do
          todo := imp.module :: todo
  return seen

def deps (ci : ConstantInfo) : Array Name :=
  ci.type.getUsedConstants ++ match ci with
    | .defnInfo v => v.value.getUsedConstants
    | .thmInfo v => v.value.getUsedConstants
    | .opaqueInfo v => v.value.getUsedConstants
    | .inductInfo v => v.ctors.toArray
    | _ => #[]

/-- Every axiom the constants `roots` rest on, found by walking the declarations themselves (as
`collectAxioms` does, but without the axiom tables each module stores for itself, which the
module's own build wrote), and any constant that could not be found. -/
def axiomsOf (env : Environment) (roots : List Name) : NameSet × NameSet := Id.run do
  let mut visited : NameSet := {}
  let mut axioms : NameSet := {}
  let mut unknown : NameSet := {}
  let mut todo := roots
  repeat
    match todo with
    | [] => break
    | c :: rest =>
      todo := rest
      if visited.contains c then continue
      visited := visited.insert c
      match env.find? c with
      | none => unknown := unknown.insert c
      | some ci =>
        if ci matches .axiomInfo _ then axioms := axioms.insert c
        todo := (deps ci).toList ++ todo
  return (axioms, unknown)

/-- Every declaration of the submission's own modules (the file and the files it ships), private
and auxiliary ones included. -/
def declaredIn (env : Environment) (mods : Array Name) : Array Name := Id.run do
  let mut out : Array Name := #[]
  for m in mods do
    if let some idx := env.getModuleIdx? m then
      out := out ++ env.header.moduleData[idx.toNat]!.constNames
  return out

/-- The constants of the submission's own modules that `root`'s value reaches. -/
def fileConstants (env : Environment) (mine : NameSet) (root : Name) : Array Name := Id.run do
  let mut visited : NameSet := {}
  let mut found : Array Name := #[]
  let mut todo := match env.find? root with
    | some ci => (deps ci).toList
    | none => []
  repeat
    match todo with
    | [] => break
    | c :: rest =>
      todo := rest
      if visited.contains c || c == root then continue
      visited := visited.insert c
      if let some m := moduleOf env c then
        if mine.contains m then
          found := found.push c
          if let some ci := env.find? c then todo := (deps ci).toList ++ todo
  return found

def sortedNames (s : NameSet) : Array Name :=
  s.toArray.qsort Name.lt

def namesJson (a : Array Name) : Json :=
  Json.arr (a.map fun n => Json.str n.toString)

/-- Every constant the pinned statement and the hole types name, other than the holes, must come
from a module the template imports (directly or not), never from the submission. -/
def pinnedNames (env : Environment) (tmod : ModuleData) (tsol : ConstantInfo) (holes : Array Name) :
    Array String := Id.run do
  let mut problems : Array String := #[]
  let anchors := tmod.imports.map (·.module)
  for m in anchors do
    if (env.getModuleIdx? m).isNone then
      problems := problems.push s!"the file does not import {m}"
  let pinned := importClosure env anchors
  let mut named : NameSet := {}
  for c in tsol.type.getUsedConstants do named := named.insert c
  for h in holes do
    if let some th := findIn tmod h then
      for c in th.type.getUsedConstants do named := named.insert c
  for c in sortedNames named do
    if holes.contains c then continue
    match moduleOf env c with
    | none => problems := problems.push s!"`{c}`, which the pinned statement names, is not defined"
    | some m =>
      unless pinned.contains m do
        problems := problems.push s!"`{c}` comes from module {m}, not from the pinned modules"
  return problems

def kernelMessage (e : Kernel.Exception) : String :=
  match e with
  | .unknownConstant _ n => s!"unknown constant {n}"
  | .declTypeMismatch _ _ _ => "declaration type mismatch"
  | .appTypeMismatch .. => "application type mismatch"
  | .alreadyDeclared _ n => s!"{n} is already declared"
  | .thmTypeIsNotProp .. => "the statement is not a proposition"
  | .deepRecursion => "deep recursion"
  | .deterministicTimeout => "deterministic timeout"
  | .other msg => msg
  | _ => "the kernel refused it"

/-- The checker's own declaration, `theorem pinned : <the template's statement> := solution`, checked
by the kernel in the submission's environment: it holds exactly when `solution` proves the pinned
statement (its type is the statement, or reduces to it). Returns the problems and how the types
compare. -/
def theoremProblems (env : Environment) (thm main : Name) (tsol : ConstantInfo) : Array String × String := Id.run do
  let some ci := env.find? thm
    | return (#[s!"the file declares no `{thm}` (a top-level theorem with exactly that name)"], "")
  let mut problems : Array String := #[]
  unless ci matches .thmInfo _ do
    problems := problems.push s!"`{thm}` is not a theorem"
  unless moduleOf env thm == some main do
    problems := problems.push s!"`{thm}` comes from {moduleOf env thm}, not from the submitted file"
  unless ci.levelParams.length == tsol.levelParams.length do
    problems := problems.push s!"`{thm}` has universe parameters {ci.levelParams}, the template {tsol.levelParams}"
  unless problems.isEmpty do return (problems, "")
  let pinned := Declaration.thmDecl {
    name := `_leanReceipt.pinnedStatement, levelParams := tsol.levelParams, type := tsol.type,
    value := mkConst thm (tsol.levelParams.map mkLevelParam) }
  match env.addDeclCore 0 512 pinned none with
  | .ok _ => return (#[], if ci.type == tsol.type then "same type" else "its type reduces to the statement")
  | .error e =>
    return (#[s!"the kernel does not accept `{thm}` as a proof of the pinned statement ({kernelMessage e}): its type is {pretty ci.type 400}, the statement {pretty tsol.type 400}"], "")

def holeRows (env : Environment) (tmod : ModuleData) (holes : Array Name) (mine : NameSet) (main : Name) :
    IO (Array Json × Array String) := do
  let mut rows : Array Json := #[]
  let mut problems : Array String := #[]
  for h in holes do
    let some th := findIn tmod h
      | throw <| IO.userError s!"the template declares no hole {h}"
    match env.find? h with
    | some (.defnInfo d) =>
      unless moduleOf env h == some main do
        problems := problems.push s!"the hole `{h}` comes from {moduleOf env h}, not from the submitted file"
      unless d.safety == .safe do
        problems := problems.push s!"the hole `{h}` is not a safe definition"
      unless d.levelParams == th.levelParams do
        problems := problems.push s!"the hole `{h}` has universe parameters {d.levelParams}, the template {th.levelParams}"
      unless d.type == th.type || Kernel.isDefEqGuarded env {} d.type th.type do
        problems := problems.push s!"the hole `{h}` has type {pretty d.type 200}, the template {pretty th.type 200}"
      rows := rows.push <| Json.mkObj [
        ("name", Json.str h.toString), ("type", Json.str (pretty d.type 300)),
        ("value", Json.str (pretty d.value 600)),
        ("file_constants", namesJson (fileConstants env mine h))]
    | some _ => problems := problems.push s!"the hole `{h}` is not a definition (def or noncomputable def)"
    | none => problems := problems.push s!"the file defines no hole `{h}` at the top level"
  return (rows, problems)

def target (env : Environment) (templateOlean : System.FilePath) (thm : Name) (holes : Array Name)
    (mods : Array Name) (mine : NameSet) (main : Name) : IO Json := do
  let (tmod, _region) ← readModuleData templateOlean
  let some tsol := findIn tmod thm
    | throw <| IO.userError s!"the template declares no {thm}"
  let (rows, holeProblems) ← holeRows env tmod holes mine main
  let (thmProblems, compared) := theoremProblems env thm main tsol
  let mut problems := pinnedNames env tmod tsol holes ++ holeProblems ++ thmProblems
  -- What `solution` rests on, and every declaration the file ships even where `solution` does not
  -- use it: a `sorry` anywhere in them is refused here, whether or not the build printed a warning.
  let (axioms, unknown) := if (env.find? thm).isSome then axiomsOf env (thm :: (declaredIn env mods).toList)
    else ({}, {})
  unless unknown.isEmpty do
    problems := problems.push s!"constants missing from the environment: {cut (toString (sortedNames unknown).toList) 300}"
  return Json.mkObj [
    ("ok", Json.bool problems.isEmpty), ("problems", Json.arr (problems.map Json.str)),
    ("holes", Json.arr rows), ("axioms", namesJson (sortedNames axioms)), ("statement", Json.str compared),
    ("pinned_modules", namesJson ((tmod.imports.map (·.module)).filter (· != `Init)))]

def lemma (env : Environment) (mods : Array Name) (main : Name) : IO Json := do
  let some idx := env.getModuleIdx? main
    | throw <| IO.userError s!"module {main} is not loaded"
  let declared := env.header.moduleData[idx.toNat]!.constNames
  -- Every declaration of the file and of the files it ships counts toward the axioms, private and
  -- auxiliary ones included.
  let (axioms, unknown) := axiomsOf env (declaredIn env mods).toList
  let mut problems : Array String := #[]
  unless unknown.isEmpty do
    problems := problems.push s!"constants missing from the environment: {cut (toString (sortedNames unknown).toList) 300}"
  return Json.mkObj [
    ("ok", Json.bool problems.isEmpty), ("problems", Json.arr (problems.map Json.str)),
    ("declarations", Json.num (declared.filter (!·.isInternal)).size),
    ("axioms", namesJson (sortedNames axioms))]

end LeanReceipt

open LeanReceipt in
def main (args : List String) : IO UInt32 := do
  let [mode, templateOlean, thm, holes, participants] := args
    | IO.eprintln "usage: lean --run Inspect.lean MODE TEMPLATE_OLEAN THEOREM HOLES PARTICIPANTS"; return 2
  let mods := names participants
  let some main := mods[0]?
    | IO.eprintln "no participant module"; return 2
  initSearchPath (← findSysroot)
  -- Declarations only: no initializers, no extension state, no code of the submission runs.
  let env ← importModules #[{ module := main }] {} (loadExts := false)
  let mine : NameSet := mods.foldl (·.insert ·) {}
  let report ← if mode == "lemma" then lemma env mods main
    else target env templateOlean thm.toName (names holes) mods mine main
  IO.println ("INSPECT " ++ report.compress)
  return 0
'''


# ---------------------------------------------------------------- processes and isolation

def _no_new_privs() -> None:
    import ctypes
    if ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError("prctl(PR_SET_NO_NEW_PRIVS) failed")


def _reap() -> None:
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def _uid_pids(uid: int) -> list[int]:
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            status = Path("/proc", entry, "status").read_text()
        except OSError:
            continue
        ids = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)", status, re.M)
        state = re.search(r"^State:\s+(\S)", status, re.M)
        if ids and uid in map(int, ids.groups()) and not (state and state.group(1) == "Z"):
            pids.append(int(entry))
    return pids


def stop_all(uid: int | None) -> bool:
    """Stop every process `uid` runs (as root), or every other process of the container (as its
    first process, in an image without the separate users). True when nothing is left running."""
    if os.geteuid() == 0 and uid is not None:
        for _ in range(100):
            pids = _uid_pids(uid)
            if not pids:
                _reap()
                return True
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            _reap()
            time.sleep(0.05)
        return False
    if os.getpid() == 1:
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        time.sleep(0.2)
        _reap()
        return True
    return False


def run(args: list[str], seconds: int, cwd: Path, env: dict, uid: int | None = None) -> tuple[int | None, str]:
    """Run `args` (as `uid` when root, with no way back to privileges), output to a file the
    command's processes cannot hold open, then stop whatever it left running."""
    extra = {}
    if uid is not None and os.geteuid() == 0:
        extra = {"user": uid, "group": uid, "extra_groups": [], "preexec_fn": _no_new_privs}
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                stderr=subprocess.STDOUT, start_new_session=True, **extra)
        try:
            code: int | None = proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            code = None
        stop_all(uid)
        log.seek(0, os.SEEK_END)
        size = log.tell()
        log.seek(max(0, size - (64 << 20)))
        return code, log.read().decode(errors="replace")


# ---------------------------------------------------------------- the trusted environment

def toolchain(pkg: Path) -> dict:
    """The toolchain's binaries by absolute path, and the pinned search path, read before any
    submitted code runs. The package's own build directory is replaced by the pinned copy when
    the image has one."""
    # The checker's own environment (ELAN_HOME, PATH), so elan finds the installed toolchain.
    env = {**os.environ, "LANG": "C.UTF-8"}
    code, out = run(["lean", "--print-prefix"], 120, pkg, env)
    prefix = Path(out.strip().splitlines()[-1]) if code == 0 and out.strip() else None
    if prefix is None or not (prefix / "bin" / "leanchecker").is_file():
        raise RuntimeError(f"no toolchain: {out.strip()[-300:]}")
    code, out = run([str(prefix / "bin" / "lake"), "env", "printenv", "LEAN_PATH"], 300, pkg, {**env, "LEAN_SYSROOT": str(prefix)})
    if code != 0:
        raise RuntimeError(f"lake env failed: {out.strip()[-300:]}")
    own = (pkg / ".lake" / "build" / "lib" / "lean").resolve()
    paths = []
    for entry in out.strip().splitlines()[-1].split(":"):
        if not entry:
            continue
        path = Path(entry).resolve()
        if path == own and PINNED_LIB.is_dir():
            path = PINNED_LIB
        if path not in paths:
            paths.append(path)
    return {"prefix": prefix, "lean": prefix / "bin" / "lean", "lake": prefix / "bin" / "lake",
            "leanchecker": prefix / "bin" / "leanchecker", "paths": paths, "own": own,
            "pinned_copy": PINNED_LIB.is_dir()}


def lean_env(tc: dict, extra: list[Path], home: Path) -> dict:
    return {"PATH": f"{tc['prefix']}/bin:/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8",
            "LEAN_SYSROOT": str(tc["prefix"]), "LEAN_PATH": ":".join(str(p) for p in [*tc["paths"], *extra])}


def collides(module: str, tc: dict) -> bool:
    """A module name that a pinned package or the toolchain already uses, as a module or a root."""
    roots = [*tc["paths"], tc["prefix"] / "lib" / "lean"]
    return any((d / f"{module}.olean").exists() or (d / module).exists() for d in roots)


def sibling_code(siblings: list[dict]) -> str | None:
    """The first sibling that runs code while it builds (see BUILD_CODE), if any."""
    for sibling in siblings:
        try:
            problem = code_at_build(str(sibling.get("source") or ""))
        except TextError as e:
            problem = str(e)
        if problem:
            return f"{sibling.get('name')}: {problem}"
    return None


def place_siblings(siblings: list[dict], tc: dict) -> tuple[list[str], list[str]]:
    """Each sibling becomes a module next to Solution.lean with a lean_lib entry of its own, so lake
    finds it when Solution imports it; returns the module names placed and the names refused."""
    placed: list[str] = []
    refused: list[str] = []
    with (PKG / "lakefile.toml").open("a") as lakefile:
        for sibling in siblings:
            name = str(sibling.get("name") or "")
            module = name[:-5] if name.endswith(".lean") else ""
            if not MODULE.fullmatch(module) or module in RESERVED or module in placed or collides(module, tc):
                refused.append(f"{name}: not a free module name")
                continue
            (PKG / f"{module}.lean").write_text(str(sibling.get("source") or ""))
            lakefile.write(f'\n[[lean_lib]]\nname = "{module}"\n')
            placed.append(module)
    return placed, refused


def scan(tc: dict, since_ns: int, participants: list[str]) -> list[str]:
    """Every pinned file or directory that changed since `since_ns` (ctime, which an unprivileged
    process cannot set back), and, as root, every one the build user could have written (owned by
    another user, or writable by group or others, unless it sits on a read-only mount)."""
    found: list[str] = []
    roots = [tc["prefix"], *tc["paths"], PKG / "challenges"]
    files = [PKG / n for n in ("lakefile.toml", "lake-manifest.json", "lean-toolchain", "MCAChallenge.lean")]
    own_ok = re.compile(r"(%s)(\.[A-Za-z.]+)?$" % "|".join(map(re.escape, participants))) if participants else None
    as_root = os.geteuid() == 0

    inside = [Path(r).resolve() for r in roots]

    def judge(path: Path, st: os.stat_result, own_dir: bool, read_only: bool) -> None:
        if own_dir and own_ok and own_ok.fullmatch(path.name):
            return
        if st.st_ctime_ns >= since_ns:
            found.append(f"changed during the build: {path}")
        elif stat.S_ISLNK(st.st_mode) and not any(path.resolve().is_relative_to(r) for r in inside):
            found.append(f"a link out of the pinned files: {path}")
        elif as_root and not read_only and (st.st_uid != 0 or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022)):
            found.append(f"writable by others than root: {path}")

    for path in files:
        try:
            st = path.lstat()
        except OSError:
            continue
        if st.st_ctime_ns >= since_ns:
            found.append(f"changed during the build: {path}")
    for root in roots:
        own_dir = Path(root).resolve() == tc["own"]
        try:
            read_only = bool(os.statvfs(root).f_flag & os.ST_RDONLY)
            if not own_dir:
                judge(Path(root), Path(root).lstat(), False, read_only)
        except OSError:
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            for name in [*dirnames, *filenames]:
                path = Path(dirpath, name)
                try:
                    st = path.lstat()
                except OSError:
                    continue
                judge(path, st, own_dir and Path(dirpath).resolve() == tc["own"], read_only)
                if len(found) >= 20:
                    return found
    return found


def copy_outputs(modules: list[str], src: Path, dest: Path) -> list[str]:
    """Copy the build outputs of `modules` into `dest` and return the modules whose .olean was
    there. The build directory and each file are opened without following a link or waiting on a
    pipe, and only regular files are copied: the build user wrote them. OutputError when one file is
    over OUTPUT_FILE_MAX bytes or all of them together over OUTPUT_TOTAL_MAX."""
    dest.mkdir(parents=True, exist_ok=True)
    built: list[str] = []
    try:
        top = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return built
    total = 0
    try:
        for module in modules:
            for ext in ARTIFACTS:
                size = _copy_output(top, f"{module}{ext}", dest, OUTPUT_TOTAL_MAX - total)
                if size is None:
                    continue
                total += size
                if ext == ".olean":
                    built.append(module)
    finally:
        os.close(top)
    return built


def _copy_output(top: int, name: str, dest: Path, room: int) -> int | None:
    """Copy `name` from the directory `top` to `dest`, at most `room` bytes; its size, or None when
    it is not a regular file there."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=top)
    except OSError:
        return None
    limit = min(OUTPUT_FILE_MAX, room)
    too_big = (f"{name} is over {OUTPUT_FILE_MAX:,} bytes" if limit == OUTPUT_FILE_MAX
               else f"the build outputs are over {OUTPUT_TOTAL_MAX:,} bytes together")
    copied = 0
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        with open(dest / name, "wb") as out:
            while chunk := f.read(min(1 << 20, limit + 1 - copied)):
                copied += len(chunk)
                if copied > limit:
                    raise OutputError(too_big)
                out.write(chunk)
    return copied


def inspect(tc: dict, job: Path, args: list[str], uid: int | None) -> tuple[dict | None, str]:
    """Run Inspect.lean on the copied outputs; its one INSPECT line, or None with the output."""
    code, out = run([str(tc["lean"]), "--run", str(job / "Inspect.lean"), *args], CHECK_SECONDS, job,
                    lean_env(tc, [job / "lib"], job), uid)
    lines = [line for line in out.splitlines() if line.startswith("INSPECT ")]
    if code != 0 or len(lines) != 1:
        return None, out.strip()[-1500:]
    try:
        return json.loads(lines[0][len("INSPECT "):]), ""
    except ValueError:
        return None, out.strip()[-1500:]


# ---------------------------------------------------------------- the job

def read_job() -> tuple[str, list[dict]]:
    """stdin is the file itself, or a JSON job {"source", "siblings": [{"name", "source"}]} when the
    file imports other files posted in its thread."""
    raw = sys.stdin.read()
    if raw.lstrip().startswith("{"):
        try:
            job = json.loads(raw)
        except ValueError:
            return raw, []
        if isinstance(job, dict) and isinstance(job.get("source"), str):
            return job["source"], [s for s in job.get("siblings") or [] if isinstance(s, dict)]
    return raw, []


def job_modules(source: str, siblings: list[dict]) -> list[dict]:
    """Every file of the job with the sha256 of its bytes, in the job's order: the file itself as
    Solution.lean first, then each sibling by the name the job gave it, placed or refused."""
    def entry(name: str, text: str) -> dict:
        return {"name": name, "sha256": hashlib.sha256(text.encode()).hexdigest()}
    return [entry("Solution.lean", source),
            *(entry(str(s.get("name") or ""), str(s.get("source") or "")) for s in siblings)]


def new_receipt(target: str, source: str, siblings: list[dict]) -> dict:
    modules = job_modules(source, siblings)
    return {"schema": "proven/LeanReceipt@1", "check_version": CHECK_VERSION, "target": target,
            "file_sha256": modules[0]["sha256"], "modules": modules,
            "toolchain": (PKG / "lean-toolchain").read_text().strip(),
            "checker": "leanchecker from the toolchain, and a checker-owned Lean reader of the built modules",
            "method": ("text pre-check of the statement; lake build as a separate user; the statement, holes and "
                       "axioms read by Lean from the built modules without running their code; leanchecker "
                       "replay of every module of the file"),
            "permitted_axioms": PERMITTED, "steps": {}}


def write_receipt(line: str, directory: Path, owner: int) -> bool:
    """Write receipt.json into `directory` when the directory is `owner`'s and closed to everyone
    else (mode 0700 or stricter, not a link); True when written."""
    try:
        st = directory.lstat()
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o077:
        return False
    part = directory / ".receipt.json.part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(line + "\n")
    os.replace(part, directory / "receipt.json")
    return True


def finish(receipt: dict, verdict: str, reason: str, **extra) -> int:
    """The receipt: in RECEIPT_DIR when the runner mounted one and the build ran as another user
    (only then can no code of the file reach it), and always as the last line of the output."""
    receipt.update(verdict=verdict, reason_code=reason, **extra)
    line = json.dumps(receipt, sort_keys=True)
    if os.geteuid() == 0:
        write_receipt(line, RECEIPT_DIR, 0)
    print("\n" + line)
    return 0


def sorry_warnings(out: str, own: list[str]) -> int:
    """The `declaration uses sorry` warnings Lake printed for the file's own modules (`own`). Lake also
    replays the warnings of the dependencies it did not rebuild, and ArkLib's part that MCAChallenge
    imports has two, so those are not counted. A second signal only: a file can switch the warning
    off, and the axiom walk in the reader is what refuses `sorryAx`."""
    if not own:
        return 0
    mine = "|".join(re.escape(m) for m in own)
    found = re.findall(rf"^warning: (?:\./)*(?:{mine})\.lean:\d+:\d+: declaration uses [`']sorry[`']", out, re.M)
    return len(found)


def mark_after(home: Path, written: list[Path]) -> int | None:
    """The scan's mark: a ctime strictly later than every write the checker made before the build.
    The file clock can be coarse: lakefile.toml, which place_siblings has just appended to, got the
    very ctime of a mark written after it, and the scan (ctime >= mark) reported it as changed during
    the build. So the mark is touched until its ctime is past its own first one (and so past every
    earlier write on a filesystem with the same clock resolution) and past every file in `written`,
    which the checker wrote. None when the clock does not move."""
    mark = home / ".mark"
    mark.write_text("")
    newest = mark.lstat().st_ctime_ns
    for path in written:
        try:
            newest = max(newest, path.lstat().st_ctime_ns)
        except OSError:
            continue
    deadline = time.monotonic() + MARK_SECONDS
    while True:
        time.sleep(0.001)
        os.utime(mark)
        since = mark.lstat().st_ctime_ns
        if since > newest:
            return since
        if time.monotonic() >= deadline:
            return None


def build(receipt: dict, tc: dict, modules: list[str], isolated: bool, own: list[str]) -> int | None:
    """lake build as the build user; returns the ctime mark taken just before, or None on failure.
    `own` are the modules whose sources the checker placed in the package."""
    home = Path(tempfile.mkdtemp(prefix="leanbuild-"))
    if isolated:
        os.chown(home, BUILD_UID, BUILD_UID)
    since = mark_after(home, [PKG, PKG / "lakefile.toml", *(PKG / f"{m}.lean" for m in own)])
    if since is None:
        receipt["steps"]["build"] = {"ok": False, "detail": (f"the file clock did not move past the checker's "
                                                              f"own writes in {MARK_SECONDS} s")}
        finish(receipt, "INFRASTRUCTURE_FAILED", "CLOCK_STOPPED")
        return None
    env = {**lean_env(tc, [], home), "LAKE_NO_UPDATE": "1"}
    env.pop("LEAN_PATH")
    started = time.time()
    code, out = run([str(tc["lake"]), "build", *modules], BUILD_SECONDS, PKG, env, BUILD_UID if isolated else None)
    sorries = sorry_warnings(out, own)
    errors = [line for line in out.splitlines() if "error:" in line][:12]
    receipt["steps"]["build"] = {"ok": code == 0, "seconds": round(time.time() - started, 1),
                                 "sorry_warnings": sorries, "errors": errors}
    if code is None:
        finish(receipt, "REJECTED", "TIME_LIMIT")
        return None
    if code != 0:
        finish(receipt, "REJECTED", "BUILD_FAILED")
        return None
    return since


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else ""
    source, siblings = read_job()
    receipt = new_receipt(target, source, siblings)
    lemma = target == "LEMMA"
    isolated = os.geteuid() == 0
    if isolated and (BUILD_UID is None or CHECK_UID is None):
        receipt["isolation"] = {"separate_users": False, "build_user": f"none: the image has no {BUILD_USER} or {CHECK_USER}"}
        return finish(receipt, "INFRASTRUCTURE_FAILED", "BUILD_USERS_MISSING")
    receipt["isolation"] = {"separate_users": isolated,
                            "build_user": f"{BUILD_USER}, uid {BUILD_UID}, apart from the checker" if isolated
                            else "the checker's own user (an image without the separate build user)"}
    template, holes = None, []
    if not lemma:
        index = json.loads((PKG / "challenges" / "index.json").read_text())
        spec = index["targets"].get(target)
        if not spec:
            receipt["steps"]["statement"] = {"ok": False, "detail": f"unknown target {target}", "holes": []}
            return finish(receipt, "REJECTED", "STATEMENT_MISMATCH")
        template, holes = (PKG / "challenges" / spec["template"]).read_text(), list(spec["holes"])
    ok, why, rows, reason = text_check(target, source, template, holes, isolated)
    if ok and siblings and not isolated:
        code = sibling_code(siblings)
        if code:
            ok, why, reason = False, code + " is refused: this checker image cannot isolate the build", "BUILD_CODE_REFUSED"
    receipt["steps"]["statement"] = {"ok": ok, "detail": why, "holes": rows,
                                     "text": {"ok": ok, "detail": why, "holes_as_written": rows}}
    if not ok:
        return finish(receipt, "REJECTED", reason)
    try:
        tc = toolchain(PKG)
    except (RuntimeError, OSError) as e:
        receipt["steps"]["setup"] = {"ok": False, "detail": str(e)}
        return finish(receipt, "INFRASTRUCTURE_FAILED", "TOOLCHAIN_UNREADABLE")
    receipt["isolation"]["pinned_copy"] = tc["pinned_copy"]
    (PKG / "Solution.lean").write_text(source)
    placed, refused = place_siblings(siblings, tc) if siblings else ([], [])
    if siblings:
        receipt["bundle"] = placed
        if refused:
            receipt["bundle_refused"] = refused
    since = build(receipt, tc, ["Solution"], isolated, ["Solution", *placed])
    if since is None:
        return 0
    return judge(receipt, tc, since, ["Solution", *placed], (template, holes, lemma))


def judge(receipt: dict, tc: dict, since: int, participants: list[str], spec: tuple) -> int:
    """Everything after the build: the tamper scan, the copy, the template, Lean's reading, replay."""
    template, holes, lemma = spec
    isolated = os.geteuid() == 0
    stopped = stop_all(BUILD_UID if isolated else None)
    receipt["isolation"]["build_processes_stopped"] = stopped
    if not stopped:
        # A process of the file's left alive could change what is read next, or write to the output.
        return finish(receipt, "INFRASTRUCTURE_FAILED", "BUILD_NOT_STOPPED")
    changed = scan(tc, since, participants)
    receipt["isolation"]["tamper_scan"] = changed or "no pinned file changed during the build"
    if changed:
        bad_image = all(c.startswith("writable") for c in changed)
        return finish(receipt, "INFRASTRUCTURE_FAILED" if bad_image else "REJECTED",
                      "IMAGE_NOT_ISOLATED" if bad_image else "BUILD_TAMPERED")
    job = Path(tempfile.mkdtemp(prefix="leancheck-", dir=JOB_BASE if JOB_BASE.is_dir() else None))
    os.chmod(job, 0o755)
    try:
        built = copy_outputs(participants, tc["own"], job / "lib")
    except OutputError as e:
        receipt["steps"]["build"]["outputs"] = str(e)
        return finish(receipt, "REJECTED", "BUILD_OUTPUT_TOO_LARGE")
    if "Solution" not in built:
        receipt["steps"]["build"]["ok"] = False
        return finish(receipt, "REJECTED", "BUILD_FAILED")
    (job / "Inspect.lean").write_text(INSPECT)
    uid = CHECK_UID if isolated else None
    if lemma:
        report, why = inspect(tc, job, ["lemma", "-", "-", "-", ",".join(built)], uid)
    else:
        (job / "tmpl").mkdir()
        (job / "tmpl" / "PinnedStatement.lean").write_text(template)
        code, out = run([str(tc["lean"]), "-R", str(job / "tmpl"), "-o", str(job / "tmpl" / "PinnedStatement.olean"),
                         str(job / "tmpl" / "PinnedStatement.lean")], 600, job, lean_env(tc, [], job))
        if code != 0:
            receipt["steps"]["template"] = {"ok": False, "output": out.strip()[-1000:]}
            return finish(receipt, "INFRASTRUCTURE_FAILED", "TEMPLATE_UNBUILT")
        report, why = inspect(tc, job, ["target", str(job / "tmpl" / "PinnedStatement.olean"), "solution",
                                        ",".join(holes), ",".join(built)], uid)
    return verdict(receipt, tc, job, built, report, why, lemma)


def verdict(receipt: dict, tc: dict, job: Path, built: list[str], report: dict | None, why: str, lemma: bool) -> int:
    steps = receipt["steps"]
    if report is None:
        steps["lean_reading"] = {"ok": False, "output": why}
        return finish(receipt, "INFRASTRUCTURE_FAILED", "INSPECT_FAILED")
    if lemma:
        receipt["declarations"] = report.get("declarations", 0)
    else:
        steps["statement"]["lean"] = {"ok": report["ok"], "problems": report["problems"], "holes": report["holes"],
                                      "statement": report.get("statement", "")}
        steps["statement"]["holes"] = [f"{h['name']} : {h['type']} := {h['value']}" for h in report["holes"]]
        steps["statement"]["ok"] = report["ok"]
        steps["statement"]["detail"] = (f"the kernel accepts `solution` as a proof of the pinned statement "
                                        f"({report.get('statement')}); every hole has the template's type"
                                        if report["ok"] else report["problems"][0])
        if not report["ok"]:
            return finish(receipt, "REJECTED", "STATEMENT_MISMATCH")
    started = time.time()
    code, out = run([str(tc["leanchecker"]), *built], CHECK_SECONDS, job, lean_env(tc, [job / "lib"], job),
                    CHECK_UID if os.geteuid() == 0 else None)
    steps["kernel_replay"] = {"ok": code == 0, "seconds": round(time.time() - started, 1), "modules": built,
                              "output": out.strip()[-2000:]}
    axioms = list(report.get("axioms") or [])
    steps["axioms"] = {"ok": not report["problems"], "axioms": axioms, "problems": report["problems"],
                       "how": ("every declaration the theorem rests on, and every declaration of the file and "
                               "of the files it ships, walked in the kernel's declarations")}
    extra = [a for a in axioms if a not in PERMITTED]
    sorries = steps["build"]["sorry_warnings"]
    if code is None:
        return finish(receipt, "REJECTED", "TIME_LIMIT")
    if code != 0:
        return finish(receipt, "REJECTED", "KERNEL_REJECTED")
    if report["problems"]:
        return finish(receipt, "INFRASTRUCTURE_FAILED", "AXIOMS_UNREAD")
    if sorries or extra:
        return finish(receipt, "REJECTED", "AXIOM_NOT_PERMITTED", extra_axioms=extra, sorry_count=sorries)
    return finish(receipt, "CHECKED", "LEAN_KERNEL_VERIFIED", sorry_count=0)


if __name__ == "__main__":
    sys.exit(main())
