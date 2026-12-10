# Static evidence export v1

`provably-fast export-site` writes a deterministic view of one or more
retained, verified campaigns. Pass `--config` once per campaign. The two JSON
Schemas in this directory are the frontend's only data contract.

The exporter does not create or improve a verdict. Verdicts come only from the
campaign's canonical retained `PromotionDecision` sequence. It replays each
decision from the complete signed campaign sides and requires the reproduced
artifact to equal the retained bytes exactly. It also re-verifies every
referenced record and refuses incomplete legacy decision history rather than
presenting it as an empty history.

Export is a public verification operation. After candidate execution is
finished, a distributable config may omit `secret_key_path` and instead pin
`authorization_digest`, the three retained-data roots, and the current
`approved_executable.*` entries. The exporter loads the full authorization
from the content-addressed ledger and never needs the signing seed. The same
public config drives `replay` and `receipt verify`; signing commands still
require the private campaign config.

Keyless public configs may name those three retained-data roots relative to
the config file itself. The recovery loader canonicalizes every relative root
and refuses a missing target before opening evidence, so the complete packet
can move without rewriting machine-local paths. Private signing and execution
configs do not gain that behavior: the campaign runner writes absolute roots
for them, and candidate execution retains its absolute-root checks.

This boundary assumes an honest evaluator distributes the intended public
config through an authenticated channel (for example, a reviewed repository
commit or an independently recorded packet digest). It also relies on
SHA-256 collision and second-preimage resistance for content-addressed ledger
objects and on Ed25519 unforgeability for the original attempt attestations.
Ledger reads re-hash object bytes before decoding them. The public config does
not make a dishonest evaluator honest, authenticate an unanchored packet, or
hide evidence; it removes signing capability from the review package while
preserving the policy needed to detect substituted or stale records.

Each record exports the retained provenance references needed to audit a
timing row: attempt, replay, receipt, logs, manifest, host-facts bytes, profile,
workload, verifier, candidate and executable identities; exact command and
measurement boundary; and the pinned repository revision, tree, and toolchain.
Digest fields remain links to the retained ledger, not claims that the static
site independently stores every referenced byte.

Only timing-qualified `PROMOTED` and `VALID_BUT_NOT_PROMOTED` decisions carry
derived timing metrics. A `VALID_BUT_NOT_PROMOTED` decision whose retained
reason is `unstable_measurement` carries no metric. Rejected, failed,
unsupported, stale, and unstable decisions therefore cannot appear on the
verified performance axis.

Schema v1 writes timings and ratios as JSON numbers, so it limits them to
JavaScript's exact integer range (`2^53 - 1`). The exporter checks this bound
before publication and fails closed if a retained or derived value exceeds it.

Baseline and candidate membership comes only from evaluator-signed
reservation-finalization artifacts. The exporter refuses the legacy bare
attestation index because it does not authenticate which side a record belongs
to.

The destination must not already exist. The exporter builds a sibling staging
directory and atomically renames it into place with a no-replace operation only
after every artifact verifies and every output file has been written. A failed
export leaves no destination tree and never overwrites a path created during
publication.
