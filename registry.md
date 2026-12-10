# registry.json

`registry.json` lists challenges whose code lives in another repository, each pinned to one commit.
It is empty today, and nothing reads it yet: a validator and the site that would list these
challenges are planned (`ROADMAP.md`). Challenges whose code is in this repository are not listed
here.

To add a challenge, open a "Challenge proposal" issue first. Once a maintainer agrees, add one entry
in a pull request. To move a challenge to a newer commit, change its `commit` in a pull request; the
maintainer who merges it reruns the challenge's verifier tests at that commit.

## Format

```text
{
  "version": 1,          format version; this page describes 1
  "challenges": [ ... ]  one object per challenge, sorted by "id"
}
```

Each challenge has these fields. All are required unless marked optional.

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Unique short name, lowercase letters, digits and `-`. Becomes the challenge's name everywhere. |
| `title` | string | One line a newcomer can follow. |
| `repository` | string | `https://` URL of a public git repository. |
| `commit` | string | Full 40-character commit SHA. Never a branch or tag: the pin is what makes a result reproducible. |
| `path` | string, optional | Directory inside the repository that holds the challenge. Default `.`. |
| `verifier` | string | `measured`, `certified`, `kernel-checked` or `reviewed` (`docs/contribute-a-challenge.md`). |
| `tests` | string | One command, run from `path`, that runs the verifier's tests offline. |
| `license` | string | SPDX identifier of the challenge's code, for example `Apache-2.0`. |
| `hosts` | list of strings | GitHub handles of the people who answer for the challenge. |
| `site` | string, optional | Its site's hostname, once it has one. |
| `added` | string | Date the entry was added, `YYYY-MM-DD`. |

## Example

Not a real entry. The repository, commit and handle are made up.

```json
{
  "version": 1,
  "challenges": [
    {
      "id": "example-small-fri",
      "title": "Fewer FRI queries at 100-bit security on a 64-bit field",
      "repository": "https://github.com/example-org/small-fri-challenge",
      "commit": "0123456789abcdef0123456789abcdef01234567",
      "path": "challenge",
      "verifier": "certified",
      "tests": "python3 -m unittest discover -s tests",
      "license": "Apache-2.0",
      "hosts": ["example-host"],
      "added": "2026-12-08"
    }
  ]
}
```
