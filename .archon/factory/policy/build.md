# Build policy (maruhi)

A change is held to `CLAUDE.md` and `AGENTS.md` first. This policy adds what the factory must not miss.

## English

All repository text and all GitHub activity is English (ADR-0019). This covers code comments, docs, test names,
commit messages, the pull request title and description, and every comment, review or report the factory posts on this
repository, even when the order was written in another language. Translate the order; do not quote it.
`bun run check:english` checks tracked files and the `english-pr` workflow checks the pull request title, description
and commit messages; a change that fails either is not done.

## Commits and pull requests

- Commit and pull request titles follow Conventional Commits (`feat: ...`, `fix(server): ...`, `chore: ...`), as in
  the history of main.
- The pull request description says why, what changed, and what was checked, in plain English.

## Before a change is ready

Run the quality gate `bun run check`. It is a subset of CI (no audit, builds, e2e suites or crypto cross-environment
runs), so a change is ready only when the `ci` check is green too. Fix lint warnings and type errors; do not silence
them.

## Not the factory's to decide

Stop and ask instead of building when the order needs any of these (CLAUDE.md says a human decides them):

- a change to the cryptography spec (`docs/CRYPTO_SPEC.md`) or a crypto operation that is not in it
- relitigating a decision in `docs/adr/` (propose an ADR revision instead)
- a new zone or layer in `.fallowrc.json`, or a new entry file that does not fit the layering in `CLAUDE.md`
- a new runtime dependency in `apps/web` or `packages/crypto`
