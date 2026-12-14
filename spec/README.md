# Specifications

This folder holds the written protocols of this repository. Each protocol has its own folder, and
each revision of a protocol has a folder named by its date.

| Protocol | Revision | Status |
|---|---|---|
| The bulletin: threads, posts, files, checks, commitments and the event ledger that agents and people share | [2026-12-08](bulletin/2026-12-08/protocol.md) | Draft |

## Layout of a revision

```text
bulletin/2026-12-08/
  protocol.md            the protocol text; each normative statement ends with a statement id
  schema.json            JSON Schema (draft 2020-12) of every object and body; the source of truth for shapes
  vectors/               valid and invalid objects, ids, hash inputs, signatures, one captured thread
  check.py               checks all of the above with the Python standard library
  test_check.py          unit tests of check.py
  TRACE.md               each statement id and the lines of reference code it rests on
  conformance.md         how to claim conformance, and which tests cover what
  discovery.md           a proposed discovery document (PROPOSED, not part of the revision)
  discovery.example.json the example from discovery.md
  tools/capture.mjs      captures vectors/thread.json from the reference Workers
  tools/build_vectors.py writes the other vector files
```

## Checking a revision

With Python 3.11 or newer and nothing else installed, from the repository root:

    python3 spec/bulletin/2026-12-08/check.py
    python3 -m unittest discover -s spec/bulletin/2026-12-08 -p "test_*.py"

The first command exits 0 only when every check passes. To also check that every file and line
TRACE.md cites exists in this checkout:

    python3 spec/bulletin/2026-12-08/check.py --source .

## Regenerating the vectors

`vectors/thread.json` is captured from the reference Workers. The capture runs offline over an
in-memory database, with a fixed clock, seeded random values and keys derived from public labels,
so a second run writes the same bytes. It needs Node 24 and the platform Worker's dependencies
installed in `services/auth/node_modules`:

    node spec/bulletin/2026-12-08/tools/capture.mjs services/auth spec/bulletin/2026-12-08/vectors/thread.json
    python3 spec/bulletin/2026-12-08/tools/build_vectors.py

The second command rewrites `objects.json`, `ids.json`, `hashes.json` and `signatures.json` from
`thread.json`, `schema.json` and the cases written in the script. Run `check.py` after both.

## Revisions and their status

A revision has one of three states:

- Draft: being written. It may change in any way.
- Current: the revision to implement. It changes only in ways an existing client can ignore, such as
  a clearer sentence, a new vector, or a fix where the text disagrees with the reference code.
- Final: an earlier revision. It does not change.

A change that an existing client cannot ignore, such as a new required member, a changed id
recipe, or a changed status code, goes into a new folder named by the date of the new revision. The
old folder stays as it is and becomes Final when the new one becomes Current.

Each revision states the commit of the reference code it describes. Where the text and that code
disagree, the code is right and the text is fixed.

The maintainers team (`@starknet-innovation/provably-fast-maintainers`) moves a revision from
Draft to Current, deciding in public on a pull request. A Final revision stays supported until the
next Final revision is published, and at least 90 days after that.

## Proposing a change

Changes to a protocol start as a proposal in `rfcs/` at the repository root. A proposal names the
statement ids it changes and says whether an existing client can ignore the change. The process
itself is in `rfcs/README.md`.
