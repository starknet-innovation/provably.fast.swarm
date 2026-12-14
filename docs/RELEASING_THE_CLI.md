# Releasing the participant CLI to PyPI

`pip install pvfast` and `uvx pvfast` as a second way to get the client. The zip
bundle and its endpoint do not change: `scripts/build_participant_dist.py` packages
the exact bytes `scripts/build_participant_bundle.py` already publishes, and
`tests/test_participant_dist.py` fails if the two ever differ.

There is no separate uvx registry. `uvx pvfast` resolves from PyPI, so one release
serves both.

## What ships

One package, `pvfast`, stdlib only, Python 3.10 or newer, no dependencies:

| In the package | From |
|---|---|
| `participant_cli.py`, `remote_client.py`, `public_preflight.py`, `internal_source_policy.py`, `local_measure.py`, `ed25519.py` | `pvfast_lab/`, byte for byte, as in the zip |
| `internal-stwo-prover-mainnet-v1.json` | `policies/`; the module reads it beside itself once installed |
| `__init__.py`, `__main__.py` | generated: the console entry points |
| `README.md`, the PyPI project page | `scripts/pvfast_pypi_readme.md`, with the bundle README's command list as its reference section; edit the page there |

Commands: `pvfast` (the client, same flags as the bundle), `pvfast-measure`
(`measure.py`, which the zip ships as a loose file), and `python -m pvfast`.

The version is `PARTICIPANT_CLI_VERSION`, so the wheel, the zip and the site's
pinned installer always carry one number.

## Before the first release

Done once, in this order: the environment before the publisher, so no release can
run unreviewed.

1. **The licence.** `LICENSE` is Apache-2.0, copyright Starknet Foundation, and it
   ships inside both artifacts. `--license` overrides the SPDX identifier if that
   choice ever changes.
2. **A protected GitHub environment named `pypi`** in this repository's settings,
   with required reviewers. The publish job runs in it, so a release waits for a
   human. Restrict its deployment branches and tags to `cli-v*`. GitHub creates a
   missing environment on first use with no protection, which is why this comes
   first.
3. **A PyPI pending publisher** for a project that does not exist yet. On
   pypi.org, under Your projects, Publishing, add a new pending publisher:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `pvfast` |
   | Owner | `starknet-innovation` |
   | Repository name | `provably.fast` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

   A pending publisher does not reserve the name. The name is taken by whoever
   uploads first, so publish soon after adding it.

Nothing needs enabling: Actions are on for this repository, and only the gate's
workflows are disabled because the gate runs locally. `release.yml` runs on a
`cli-v*` tag or a manual dispatch only, so it costs minutes only when we publish.

No PyPI API token is created or stored. PyPI mints a token that expires in 15
minutes from the workflow's OIDC identity, and `id-token: write` is granted to the
publish job only. The job makes that exchange itself, as PyPI documents, rather
than through `pypa/gh-action-pypi-publish`: the organization's Actions policy
allows GitHub's own actions and not that one.

## Releasing

```bash
# Local dry run: lay out the tree, build both artifacts, install and exercise them.
cd research/discovery
python3 scripts/build_participant_dist.py --out /tmp/pvfast-dist --build
python3 -m unittest tests.test_participant_dist -v
python3 -m venv /tmp/pvfast-check
/tmp/pvfast-check/bin/pip install /tmp/pvfast-dist/dist/*.whl
/tmp/pvfast-check/bin/pvfast --version
```

Then tag the reviewed commit and let the workflow build, check and publish:

```bash
git tag cli-v1.22.0 && git push origin cli-v1.22.0
```

The build job runs the same checks as the dry run plus `twine check` and a scan
that refuses machine-local paths or secrets in either artifact. The publish job
then waits for an environment reviewer.

The tag must name the client version. A fix to the PyPI page or metadata alone,
with the client unchanged, ships as a post-release: tag `cli-v1.22.0.post1`, and
the package becomes `1.22.0.post1` while the client inside still reports 1.22.0.
The build refuses any tag that names another version. A PyPI page only changes
with a new release, because a published version's files are final.

## After publishing

```bash
python3 -m venv /tmp/pvfast-pypi && /tmp/pvfast-pypi/bin/pip install pvfast
/tmp/pvfast-pypi/bin/pvfast --version
uvx pvfast --version
```

Both must print `participant-cli/<version>`.

## The `provably-fast` alias

`provably-fast` catches people who search PyPI for the site's name. It has no code of its own:
it depends on `pvfast` (the version this checkout carries, or later) and adds a `provably-fast`
command that is `pvfast`, so `pip install provably-fast` and `uvx provably-fast` both reach the
client. `scripts/build_participant_dist.py --alias` lays it out, and `tests/test_participant_dist.py`
checks it.

`release.yml` builds and checks it beside the client in every release. The publish job uploads
pvfast first, then mints a second token and uploads the alias with `--skip-existing`. So the
alias's version (`ALIAS_VERSION`) goes out once, and later releases skip it until that version
changes. A failed alias upload is a warning and never fails the release.

Its first upload needs a pending publisher on PyPI, added by the account owner under Your
account, then Publishing, then Add a new pending publisher, then GitHub:

| Field | Value |
|---|---|
| PyPI Project Name | `provably-fast` |
| Owner | `starknet-innovation` |
| Repository name | `provably.fast` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

A pending publisher does not reserve the name: if someone registers `provably-fast` first, it
lapses.
