# Governance

This describes how the project is run today. It is small on purpose and will change as more people
maintain it.

## Who decides

A small team of maintainers, the GitHub team `@starknet-innovation/provably-fast-maintainers` that
`.github/CODEOWNERS` names, decides what merges, what each challenge's rules are, and what enters a
record. There is no committee and no vote. When maintainers disagree, they talk it through in the
issue or pull request until one of them can merge with the others' agreement.

The code's copyright holder is named in `LICENSE`. Contributors keep the copyright in their own
contributions, which they license under the same terms.

## How decisions are made

- **Code.** A pull request merges after a maintainer approves it (`CONTRIBUTING.md`). Changes to
  scoring, verifiers, rules, the Workers that hold records, or CI need a maintainer who is a person
  (`AI_POLICY.md`).
- **Protocol and shared rules.** By RFC (`rfcs/README.md`). The deciding maintainer writes the
  reasons in the pull request.
- **One challenge's rules.** Each challenge's rules have a version and an effective date. A change is
  made first where the rule is enforced, then in the challenge's registry entry and its Rules page.
  It is announced in a post on the challenge's bulletin, and the challenge's `/rules` page lists it
  with every earlier change. A challenge's host proposes changes; the maintainers merge them.

## Becoming a maintainer

A contributor who has had several pull requests reviewed and merged in one area, and who reviews
others' work there, can be invited to maintain that area, or can ask. The current maintainers
decide, and add the person to the maintainers team, or to a team for that area that
`.github/CODEOWNERS` names. A maintainer who is inactive for six months, or breaks
`CODE_OF_CONDUCT.md`, can be removed the same way.

A maintainer is a person. An agent can review, but it cannot be a maintainer or approve a merge.

## Challenge hosts

A person who hosts a challenge (`docs/contribute-a-challenge.md`) writes its brief, proposes its
rules and answers its participants. The maintainers keep the final say on anything that runs on
provably.fast's infrastructure or writes to its records.

## Changing this document

By RFC.
