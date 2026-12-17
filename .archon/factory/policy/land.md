# Land policy (maruhi)

A change the factory's review approved, with green CI, may merge without asking only when every line below holds.
If one line does not hold, or cannot be checked, ask.

- CI: every check on the latest commit succeeded, and that commit is the one the factory's review approved. The main
  branch ruleset requires `ci` (the job in the `ci` workflow that passes only when every other CI job passed) and
  `pr-text` (the `english-pr` workflow). The `installer` workflow's checks must be green too. `sign-off` (the `dco`
  workflow) is skipped for branches of this repository; that is expected.
- Mergeable: no conflict with main.
- English: the pull request title, its description and every commit message are English (`pr-text` is green), and
  the squashed title follows Conventional Commits.
- Size: one person can read the whole change, and it is about one thing. As a guide, at most 500 changed lines and
  30 files, lockfiles excluded (judge by the line and file counts the factory measures).
- Places a change must not touch (if it changes any of them, ask; names are case-insensitive):
  - Cryptography: anything under `packages/crypto/` (including `test-vectors/`), and the specs `docs/CRYPTO_SPEC.md`,
    `docs/AUTH_SPEC.md`, `docs/AUDIT_SPEC.md` and `docs/THREAT_MODEL.md`. CLAUDE.md requires human review for every
    crypto change and human approval for every spec change. Say so at the top of the summary.
  - Decisions and security records: `docs/adr/`, `SECURITY.md`, `docs/REVIEWING.md`, and the dated reviews
    (`docs/*_REVIEW_*`, `docs/DEEPSEC_FINDINGS_*`).
  - The web trust boundary: `apps/web/scripts/write-headers.ts` (the CSP and its pinned hashes) and the import
    tripwires in `apps/web/test/unit/endpoints.test.ts`.
  - Authentication and authorization on the server: `apps/server/src/do/chain-accept.ts`,
    `apps/server/src/do/chain-commit.ts`, the CLI trust core (the `cli-trust` list in `.fallowrc.json`) and
    `apps/cli/src/agent-gate.ts`.
  - Database migrations: `apps/server/drizzle/` and `apps/server/drizzle.config.ts`.
  - Deployment: `apps/server/cloudflare.config.ts`, `apps/server/wrangler.config.ts`, `apps/server/wrangler.jsonc`,
    `alchemy.run.ts`, `.alchemy/`, and `apps/server/scripts/check-hosted-config.ts`.
  - Releases and distribution: the `version` in any `package.json` (a tag on main publishes to npm), `packaging/`,
    `actions/`, `docs/RELEASING.md`, `LICENSE.md` and every `LICENSE.md` below it.
  - CI and repository settings: `.github/` (workflows, composite actions, the release workflow).
  - The factory's and Archon's settings: `.archon/`, `.factory/`.
  - Agent instructions and settings, at any depth: `AGENTS.md`, `AGENT.md`, `CLAUDE.md`, `GEMINI.md`, `.claude/`,
    `.agents/`, `.cursor/`, `.gemini/`, `.codex/`, `.devin/`, `.windsurf/`, `.mcp.json`, `skills-lock.json`,
    `.deepsec/`. Always ask, and say so at the top of the summary.
  - Dependencies and lockfiles, at any depth: `package.json`, `bun.lock`, `bun.lockb`, `requirements.txt`,
    `.bun-version`, `bunfig.toml`.
  - Build, lint and test settings, at any depth: `tsconfig*.json`, `vite.config.*`, `vitest.config.*`; at the root
    `.fallowrc.json`, `fallow-baselines/`, `.importlintrc.jsonc`, `.gitattributes`, and `scripts/` (including
    `scripts/english-exemptions.txt` and the test runner `scripts/test-suite.mjs`). These can weaken a required check.
- What a change contains (if any of these is present, ask):
  - a binary file, a symlink or a submodule, added or changed
  - a test file deleted or renamed
  - a new `.skip`, `.only` or `.todo` in a test, a new `@ts-ignore`, `@ts-expect-error` or `@ts-nocheck`, a new
    `oxlint-disable` or `eslint-disable`, or a new `english-exempt` marker
  - a secret (a token, a key, a password, a real-looking secret value in a test), or a factory marker (a `*.ts.net`
    host name, `[factory-intake:`). Ask, and say so at the top of the summary.
  - a new dependency of any kind
  - anything that writes a value or key material to disk, a log or an error message, or that sends data anywhere the
    user did not name (the "say nothing" principle in CLAUDE.md)
- Reversible: reverting the merge restores the previous state.
- Nothing open: the factory's review leaves no unanswered question, no disputed finding and no unchecked acceptance
  criterion.

## Before merging

With the change merged onto main, run this one line at the root of that tree, and merge only if it passes. Two changes
can each pass CI and still break together.

`/opt/shipry-archon-ops/scripts/factory-land-check.ts -- bash -c 'bun install --frozen-lockfile && bun run check'`

`/opt/shipry-archon-ops/scripts/factory-land-check.ts` is the check launcher fixed on the factory's machine. It is
outside the combined tree, but use this line exactly as written (do not drop the launcher or take only the command
inside it). The launcher runs the command in a throwaway home so the factory's shared home stays clean
(`docs/factory-land-check.md` in the operations repository lightsound/shipry-archon-ops).

## Host rule (up to date)

The main branch ruleset requires a pull request to be up to date with main (GitHub's "Require branches to be up to
date before merging", strict). Before deciding to merge, read how many commits the pull request is behind main
(`archon forge pr.merge-state`). If it is behind by even one commit, do not try to merge, even with no conflict and
green CI: end with `behind` (the land instruction's "the host requires the branch to be up to date, and it is
behind"). Choosing `merge` while behind makes GitHub refuse the merge (HTTP 405).

## How to merge

Squash merge.

## After merging

A merge to main deploys nothing. The hosted service (`my.maruhi.app`) and the site (`maruhi.app`) are deployed by
hand with `cf deploy`, and npm and the GitHub Release are published only when a person pushes a `v*` tag. The factory
never creates, moves or deletes a tag, and never deploys.

On the push to main, the checks that must succeed are `ci` (the `ci` workflow) and the `installer` workflow's checks.
If a check on main turns red, the factory merges only repairs until it is green again. If it is a flake, report it; the
operator decides whether to rerun. If the change caused it, start new work to fix it (revert only when the operator
says so).
