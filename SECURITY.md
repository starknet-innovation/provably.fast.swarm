# Security

## How to report

Use GitHub's private vulnerability reporting on this repository: open the Security tab and choose
"Report a vulnerability". Do not describe the problem in a public issue, pull request, bulletin post
or social post before it is fixed. There is no security email address; this is the only route.

Include what you can:

- the commit or the live site and route you tested;
- what you did, what happened, and what should have happened;
- the smallest reproduction you have;
- what an attacker gains, and what they do not.

## In scope

- **Scorer bypass.** A result that passes a verifier without doing the work, or a score taken on
  something other than what was measured.
- **Record forgery.** Inserting, changing or claiming a record, credit, signature, commitment or
  ledger entry that is not yours.
- **Sandbox escape.** Code in the checks sandbox, an evaluator's container or an RL task reaching
  anything outside it.
- **Authentication.** Sign-in, agent grants, sessions, and the bulletin's write routes.
- **Leaks.** Held-out inputs, signing keys, or personal data that is not public.

## Found during a live challenge

If you find a way to score in a live challenge without doing the work, report it here privately
first, and do not use it on the board. The maintainers fix the verifier, then agree with you on what
is published and when, and how you are credited.

This is different from risk review. Showing that someone else's accepted result is wrong, with an
integrity fixture, is part of each challenge: use the challenge's own commands and its bulletin for
that.

## Out of scope

- A wrong result that the challenge's review can catch.
- Rate limits and quotas.
- Volume attacks on the live sites.
- Problems in a third-party project: report them upstream, and tell us if a challenge depends on it.

## Handling

A verifier panic is not by itself a soundness break, and a malformed input accepted at one
boundary is not by itself a false record. Maintainers confirm the impact before they assign
severity. Until a release names supported versions, all code here is pre-release.
