# Dependency Audit: Artifact Schema v2

The first Rust lockfile is intentionally small and version-pinned. The evaluator
artifact crate uses:

- `sha2` for SHA-256 content identities;

The first draft used `serde_json 1.0.149`, which introduced `zmij` for
floating-point formatting. Source review found a build script and substantial
unsafe SIMD code. The v1 schemas contain no floating-point fields, so that code
was unreachable from accepted artifacts, but compiling it still expanded the
evaluator trust boundary.

Rather than download a different parser or accept that surface, v1 now uses a
small fixed-order binary codec implemented in the artifact crate. Only `sha2`
remains as a direct dependency. Changing the codec requires a new schema version
and migration tests; it must not silently change artifact identities.

The strict receipt envelope additionally uses pinned `serde 1.0.229` and
`serde-zap 0.1.1`. Stwo's proof types already use Serde. The audited decoder
bounds every read by the input, refuses sequence preallocation when a claimed
count exceeds the remaining bytes, and denies panic-prone operations in the
crate itself. The evaluator still applies its own whole-receipt limit, exact
magic/version checks, trailing-byte rejection, and canonicality checks for the
envelope's public inputs and claimed sums. This codec is not used for evaluator
artifacts or unversioned policy. Because the dependency is pre-1.0, any upgrade
requires source review, a receipt-version decision, and fresh negative tests.

The receipt-boundary claims above are exercised by the strict-profile tests in
`crates/strict-profile/src/receipt.rs`. The exact combined tree at
`7d7732c9d7bcdafc2b9be726992347e35fac2b07` is recorded by run 32660761269 of the Policy Gate on
the internal repository.

## Ed25519 for attempt attestation (schema v5)

Schema v5 signs each attempt, which needs a signature implementation inside the
evaluator trust boundary. The choice is `ed25519-dalek` pinned at `=2.2.0` with
default features off and only `std` and `zeroize` enabled.

Version 2.x rather than 3.0.0: 3.0.0 is a fresh major release, and this is
trusted-core code where the mature line with the longer deployment history is
the conservative choice. The pin is exact, so an upgrade is a reviewed decision
with fresh negative tests, not a lockfile refresh.

Features are deliberately narrow. `rand_core` is off because the evaluator
never generates keys; a campaign key is created outside this repository and
supplied as bytes, so no randomness source enters the boundary this way.
This is a claim about `ed25519-dalek`'s own feature set specifically, not
about the workspace's `Cargo.lock` as a whole: `rand_core` still appears
transitively through Stwo's proving-side randomness (`cargo tree -i
rand_core` resolves the path back to `stwo`/`ark-std`, never to `signature`
or `ed25519-dalek`). The evaluator also depends directly on `getrandom` for
publication temporary names, as documented below; it is not used for
Ed25519 key generation. `serde`,
`pkcs8`, `pem` and `batch` are off because artifacts use this repository's own
canonical codec and verify one signature at a time. `legacy_compatibility` is
off: it relaxes verification, which is the opposite of what a trust boundary
wants. `zeroize` is on so a signing key does not outlive its use in process
memory.

Verification uses `verify_strict`, not `verify`. The strict variant rejects
non-canonical encodings and small-order/torsion components that plain
verification accepts. For a signature that gates promotion, unforgeability
needs to be a property of the check rather than of the caller's inputs.

This pulls in `curve25519-dalek 4.1.3`, `ed25519 2.2.3`, `signature 2.2.0`,
`subtle`, `zeroize`, and `fiat-crypto`. `curve25519-dalek` has a build script
that selects a field-arithmetic backend for the target; it generates no code
from network input and is not a package install hook of the kind the npm/Bun
rules above prohibit. `fiat-crypto` is formally verified field arithmetic. The
whole set is widely deployed and the same code path the signature relies on.

These claims are exercised by `crates/artifacts/tests/attestation.rs`, which
covers signature coverage of every bound field, corruption at all 64 signature
byte positions, an attacker key that authorizes itself, key substitution in the
authorization, and the unknown algorithm/domain/purpose paths.

### Publication temporary-name randomness

`provably-fast-replay` and `provably-fast-cli` depend directly on
`getrandom = 0.2.17`. Each crash-durable publication attempt obtains 128 bits
from the operating system to propose a private temporary filename. The
randomness reduces accidental stale-name collisions and prevents a process
that cannot read the evaluator-owned `0700` directory from predicting a name
to pre-create. It is not an artifact identity, signature nonce, challenge, or
security parameter.

The authoritative exclusivity check is `open(..., O_CREAT | O_EXCL)` through
Rust's `create_new(true)`, not an assumption that random names never collide.
A collision is retried with fresh bytes, up to a bounded 32 attempts. If the
OS randomness service is unavailable, or no exclusive name can be allocated,
publication fails as infrastructure failure before any object is acknowledged.
This does not defend against a process with the evaluator's own uid and write
access to the private store; that principal is already inside the documented
evaluator trust boundary.

## `clap` for the Lane 2 CLI (internal issue #25)

`crates/cli` is the operator-facing MVP interface, not the trusted evaluator
core: it parses `argv` (evaluator-controlled, never candidate-controlled) and
calls already-reviewed library functions in `provably-fast-replay`,
`provably-fast-baseline`, and `provably-fast-artifacts` unchanged; see
`docs/REVIEW_PROCESS.md`'s Interface risk class. The bar for a dependency here
is therefore "does it materially widen the *evaluator's* trust boundary?"
rather than the stricter bar applied to `crates/artifacts`/`crates/replay`
above, but the same discipline of reading what a dependency actually pulls in
before adding it still applies.

Choice: `clap 4.6.6`, `default-features = false`, features
`["std", "derive", "help", "usage", "error-context"]`. Researched against
current (2026-08) community consensus rather than assumed: [Rain's Rust CLI
recommendations](https://rust-cli-recommendations.sunshowers.io/cli-parser.html)
states projects "should" use `clap` for exactly this shape of tool (a
multi-command interface consumed by humans, scripts, and agents); the
[HN](https://news.ycombinator.com/item?id=44429695)/[Lobsters](https://lobste.rs/s/ywkt0i/parsing_arguments_rust_with_no)
consensus is `clap` specifically when others will consume the CLI (this one
is internal #13's documented interface for "humans, agents, and the future site"),
reserving minimal parsers (`lexopt`, `pico-args`) for tools that must avoid
dependencies entirely. Hand-rolling was rejected on the same grounds this
project already used for the artifact codec's *own* prior serde_json
rejection lower in this document (not "avoid a dependency on principle,"
but "read what it actually costs and decide"), plus the concrete downside of
hand-rolling an argument parser: no `--foo=bar`, no `-abc` short-flag
condensing, no `--` end-of-options, no derived `--help`, each a real,
separately-implemented failure mode `clap` has already had audited by a much
larger user base.

`default-features = false` drops `color` (`anstream`/`colorchoice`),
`suggestions` (`strsim`'s Jaro–Winkler typo correction), and `wrap_help`
(`terminal_size`), none of which this CLI's machine-and-human contract
needs. Confirmed via `cargo tree -p provably-fast-cli`: this adds exactly six
packages (`clap`, `clap_builder`, `clap_derive` (proc-macro), `clap_lex`,
`anstyle`, `heck`), no new `syn`/`quote`/`proc-macro2` tree, since those were
already present transitively via `ed25519-dalek`'s `zeroize_derive`.

Source-reviewed for the same class of concern that sank `serde_json`:
`clap`, `clap_builder`, `clap_derive`, and `heck` all declare
`forbid(unsafe_code)`. The only real `unsafe` in the added tree is one block
in `anstyle` (ANSI-code byte parsing, unreachable here since `color` is off)
and `clap_lex`'s handling of `OsStr` byte boundaries when an argument is not
valid UTF-8: exactly the kind of platform-string handling a hand-rolled
parser would have to implement itself, just unaudited. No build script in
any of the six.

Output is deliberately not JSON via `serde`: `crates/cli/src/output.rs`
implements a minimal, hand-written encoder for the CLI's own flat, known
result shapes (see that module's doc comment), the same reasoning this
document already applied to the artifact schema's own codec: a general
serializer would be unused machinery for a fixed set of string/int/bool/list
fields, and would reopen exactly the dependency-surface question this
section exists to answer, for no corresponding gain.

These claims are exercised by `crates/cli/tests/demo_spine.rs` (a clean
checkout builds, runs, and promotes a real candidate through the CLI binary
alone, with no library call from the test itself) and the unit tests in
`crates/cli/src/{kv,config,ledger,exit,output,error}.rs`.
