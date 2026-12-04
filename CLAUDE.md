# CLAUDE.md — maruhi

maruhi (㊙) is a general-purpose diskless secrets manager running on Cloudflare.
It is self-hostable (a single `cf deploy` into the user's own CF account)
and serverless. E2EE (zero-knowledge) is the default. The brand spelling is
always lowercase `maruhi`.

## Absolute rules (violations forbidden)

### Cryptography & security
- Crypto primitives are WebCrypto plus the selected HPKE library only. **Never
  invent custom protocols or primitives**. The one bridge allowed is the
  CRYPTO_SPEC §2 shim: where a runtime's WebCrypto lacks a standard algorithm
  the suite needs (today cSHAKE256 on Bun), the CLI exposes that runtime's own
  native implementation of the same algorithm under its WebCrypto name; it
  never replaces an algorithm the runtime has, and it goes away once the
  runtime ships the algorithm
- The crypto spec is `docs/CRYPTO_SPEC.md`, the single source of truth. Do not
  implement crypto operations that are not in the spec. Spec changes update the
  spec first, get human approval, then get implemented
- Changes to `packages/crypto` always go through human review. Write test
  vectors first and confirm the implementation passes them
- Plaintext secrets never cross the server API. API-boundary types are the
  `EncryptedPayload` family only (enforced via Schema)
- Actors in the membership log and audit log are **internal user_id and key
  fingerprints only**. Provider identity such as GitHub IDs is never written
  into append-only structures
- No real secrets in the repo, tests, or `.dev.vars`. Always use dummy values
- No telemetry or any external reporting is implemented (the "say nothing"
  principle). Communication with a peer the user explicitly named, for the
  user's own purpose (the sync destination `maruhi sync`; the identity-backing
  lookup `identityBacking = github-signing-keys` — a public-API check that sends
  only the named login, disabled with `none`), is not telemetry
  (2026-09-13 IV ruling)

### CLI diskless invariants
- Never write plaintext secrets to disk. `maruhi run -- <cmd>` passes values by
  memory injection into the child process's environment variables only
- Do not build features that generate or emit `.env`-style files (export is
  future SOPS compatibility only, and explicit)
- The CLI may persist only: the maruhi API token (OS keychain), the master
  secret key (OS keychain), and non-secret configuration
- Value-displaying commands (e.g. cat/export of a value) refuse and print a
  message under AI-agent environments. The implementation is a fail-closed
  two-layer gate (ADR-0016 decision 7 — `ensureValueDisplayAllowed` in
  `apps/cli/src/agent-gate.ts`): the primary boundary is "are stdin and stdout
  both terminals" (`Stdio` service), the secondary layer is known-agent
  detection (std-env — `detectAgentProfile` in `live.ts`). Inputs come through
  Effect services; `process.*` is never read directly. Non-ceremony `isAgent`
  gates (invite / recovery etc.) stay deny-list-based (decision 7's scope)
- Never emit plaintext values or key material into logs, error messages, or
  crash reports

### The web dashboard is the Trusted Computing Base
Under E2EE, decryption happens on the client, so an XSS in the web frontend
leaks every secret. Therefore:
- A strict CSP is mandatory (`script-src 'self'` and `style-src 'self'`
  baseline; no inline scripts or eval). Two exceptions, each allowed only by
  the SHA-256 of its exact text (see `apps/web/scripts/write-headers.ts`): the
  bootstrap script produced by our own build, hashed at build time (owner
  approval 2026-08-01), and the fixed `@position-try` stylesheet that Astryx's
  layers insert at runtime, pinned in `style-src` and re-checked by the web
  e2e (owner approval 2026-10-23). `'unsafe-inline'` is forbidden in all cases
- No third-party scripts, CDNs, or analytics are ever loaded. All assets are
  self-hosted (Workers Static Assets)
- `dangerouslySetInnerHTML` and equivalent raw-HTML injection are forbidden
  (checked by React Doctor / review)
- Keep dependency additions minimal and the frontend supply chain small

### Web UI (Astryx) styling discipline (ADR-0013)
- Visual changes start at `apps/web/theme/` defineTheme (tokens / variants).
  Brand definitions live only there
- Per-component adjustments use the Astryx `xstyle` prop only, written with
  `stylex.create` + typed tokens (`@astryxdesign/core/theme/tokens.stylex`).
  No raw hex values or magic numbers
- `className` and inline `style` are forbidden (oxlint errors). No external CSS
- Raw-DOM `stylex.props` and new visual patterns live only under
  `apps/web/src/ui.package/`
- Consider customization strictly in this order: ① defineTheme (including new
  variants) → ② xstyle → ③ composition wrapper in ui.package → ④ new hand-built
  component in ui.package (using only Astryx's public API: hooks / tokens etc.)
  → ⑤ issue / PR to upstream (facebook/astryx). UX redesign is an option at
  every stage
- **`astryx swizzle` is forbidden**. Not just the command — bringing Astryx
  internal source into this repository by any means is forbidden (reading the
  internals for learning is fine, copying is not). Upstream bugs are handled by
  strict pinning and "reverting the upgrade PR"; never hot-fix via swizzle
- Hand-written StyleX (`stylex.create`, including for xstyle) requires the
  StyleX compiler at build time and silently renders unstyled without it.
  Consuming prebuilt CSS and defineTheme does not need the compiler
- When the same xstyle override appears 2–3 times, propose promoting it to a
  defineTheme variant or into ui.package to a human (no backflow)
- Do not guess an Astryx component's API — check with
  `astryx component <name> --json`. Versions are stable-only (no canary),
  strictly pinned, and updated via the `astryx upgrade` codemod in a dedicated PR

### Architecture
- Authentication follows `docs/AUTH_SPEC.md`. No automatic account linking by
  email. Sessions are DB-backed (no stateless-JWT-only sessions)
- Drizzle types (table types, select result types) never leave the repository
  service. Public APIs use domain types and Effect types only
- RSC (server components) are static shells only. Secret-handling logic and
  decryption always live in client components / client code
- No Bun-specific APIs (`bun:*`) in server code. The Worker side uses Web
  standards + Workers APIs only
- **Effect fence**: Effect v4 is the orchestration layer (server, CLI, core,
  api-schema). The two trusted leaves — `packages/crypto` and the shipped web
  bundle (`apps/web/src`) — are Effect-free by contract. crypto imports nothing
  from `effect` / `@effect/*`, not even types (the `packages/crypto` override
  of `no-restricted-imports` in `vite.config.ts`); the web bundle takes types
  only (`import type`, the value-import tripwire in
  `apps/web/test/unit/endpoints.test.ts` — rulings BR / CD). Branded types are
  used only where they carry an invariant
- Past design decisions live in `docs/adr/`. Do not implement anything that
  relitigates an ADR decision (propose changes as an ADR revision to a human)

## Tech stack

| Layer | Technology |
|---|---|
| Runtime (dev/CLI) | Bun 1.4.4 (strictly pinned via `.bun-version`. Reached the 1.4 line per ADR-0004) |
| Server runtime | Cloudflare Workers (workerd) + Durable Objects + D1 |
| Server HTTP layer | Effect v4 `effect/http-api` HttpApi (no Hono) |
| App foundation | Effect v4 line (pinned. Current `4.2.0`) |
| DB | Drizzle v1 (`drizzle-kit` migrations, confined inside the Effect service boundary). D1 + DO SQLite |
| Frontend | React + FunStack (funstack-static + funstack-router) + Astryx (StyleX-based. ADR-0013) |
| CLI | `effect/cli` + Effect. gunshi is retired (ADR-0016). HttpApi-derived typed client |
| IaC | Current deploys are the plain `cf` CLI (Cloudflare's wrangler successor — the deployment config is `cloudflare.config.ts`; `wrangler.jsonc` stays as the test-harness config). Alchemy v2 is decided (ADR-0012) but not yet adopted. The self-hosted artifact stays `cf` |
| LP / docs | Nimbus on Astro (ADR-0008 revision 2). `apps/site` = apex `maruhi.app` (LP `/` + docs `/docs`). Separate deploy from the product origin `my.maruhi.app` |
| Lint/Format | vite-plus (`vp`: oxfmt + oxlint (type-aware via tsrs) + built-in typecheck; Effect diagnostics via @effect/tsgo's effecttsgo preset, run through the `effect-tsgo --tsrs-lint` wrapper in the `lint` / `typecheck` scripts) + ImportLint + fallow + React Doctor |

## Monorepo layout

```
packages/
  crypto/        # E2EE core. WebCrypto + HPKE. Runs in every environment (browser/Bun/workerd). Human review required
  core/          # Domain types, Effect Schema, shared logic
  api-schema/    # HttpApi definitions (shared source for server impl and client derivation)
  test-kit/      # Test data builders shared by the CLI and server tests, and mock routes typed from the API definition (`lib/`, not `src/`: never shipped, imported by tests only)
apps/
  server/        # Workers + DO + D1. Effect HttpApi
  cli/           # `effect/cli` + Effect. `maruhi` / `mh` binaries
  web/           # FunStack dashboard (product origin my.maruhi.app)
  site/          # Nimbus (Astro). LP (/) + docs (/docs) on apex maruhi.app. Independent cf config
```

### CLI source layout (`apps/cli/src`)

- A command group lives with its domain. When the group's domain is a `*.package/` directory (for example `sync` or `audit`), the group is in `<domain>.package/command.ts`; otherwise it is in `commands/<group>.ts` (for example, the `token` group stays in `commands/token.ts`, as the token domain stays at the src root). `commands/index.ts` composes the root command and `COMMAND_SPECS`.
- A `*.package/` directory has at most two entries. `index.ts` re-exports only what other `src` files use. `command.ts` tags with `@public` only the command pieces (`make*Commands`, `*Config`) that `commands/index.ts` imports; nothing else imports `command.ts` (pinned by `apps/cli/test/package-entries.test.ts`). `@public` is not used anywhere else.
- Tests may import package internals directly (`apps/cli/test/**` is excluded from ImportLint).
- When files move, update file references in live docs and source comments (checked by `apps/site/test/unit/doc-paths.test.ts`). Dated records — `docs/adr/`, `docs/notes/`, `docs/DEEPSEC_FINDINGS_*`, `docs/*_REVIEW_*`, and the dated implementation notes in `ROADMAP.md` — keep the paths they were written with. The one exception is the file-path headings of the record ADRs (`docs/adr/0021` to `0030`): a heading follows its file, and the first line under it keeps the path the file had at the audit (`Moved <date> from`). `apps/site/test/unit/adr-record-headings.test.ts` checks that every heading names a tracked file; the `Moved` line is a review item.

### Layers (enforced by fallow `boundaries` in `.fallowrc.json`)

- Workspace packages sit below the apps. `crypto` imports no other workspace package, `core` may import `crypto`, and `api-schema` may import `core` and `crypto`. `test-kit` sits above the three and is imported by test files only: no `src` zone lists it. Packages never import an app, and apps (`cli`, `server`, `web`, `site`) never import each other.
- CLI (`apps/cli/src`): six zones. A zone imports itself and the zones listed below it.
  1. Entry: `bin.ts`, `index.ts`, `cli.ts`, `cli-runner.ts`.
  2. Command layer: `commands/**` and each `*.package/command.ts`.
  3. Features: every domain file that no lower zone lists, the rest of each `*.package/` directory included.
  4. Open pipeline: `context.ts`, `device-gaps.ts`, `device-ops.ts`, `device-sync.ts`, `rotation-sweep.ts`. It opens a session, a project or an environment for a feature.
  5. Trust core: the files that check what the server says (chain sync and append, anchors, attestations, manifests, floors, pins and fingerprints, DEKs and wraps, values and meta statements, scope and session). The list is `cli-trust` in `.fallowrc.json`.
  6. Kernel: the files that depend on no other CLI zone (errors, display, io, notices, config, keychain, the API client, small helpers). The list is `cli-kernel` in `.fallowrc.json`.
  - The command layer, the features and the open pipeline may import the entry files for types (`CliServices`, the service set the entry provides, is declared in `cli.ts`). The trust core and the kernel declare the services they use. No other import points upward, a type-only one included.
  - A new domain file is a feature. Listing it in a lower zone is a change to `.fallowrc.json`; a new zone is a change to this list too.
- Server (`apps/server/src`): ten zones. A zone imports itself and the zones listed below it, with the exceptions named here.
  1. Entry: `index.ts`. It is the only file that imports `handlers/**`.
  2. Handlers: `handlers/**`. They import the data layer and the base, and `programs/` for types only. They import nothing under `do/` and no scheduled work.
  3. Scheduled work: `ops/ops-alerts.ts`, `ops/ops-backup.ts`. It imports the base, and the object and the replica for types only.
  4. Object: `do/chain-do.ts` (the Durable Object class) and `restore-worker.ts`. They import neither handlers nor the scheduled work.
  5. Programs: `programs/**`.
  6. Acceptance (`do/chain-accept.ts`, `do/chain-commit.ts`, `do/lease-chain-grants.ts`, `attestation-accept.ts`, `checkpoint-accept.ts`) and the replica (`do/chain-anchors.ts`, `do/do-mirror*.ts`, `do/do-snapshot-*.ts`, `do/do-ops.ts`). The two never import each other.
  7. Data layer: `data.package/**`, `dek-wraps.ts`, `quotas.ts`, `server-key.ts`, `storage-guard.ts`.
  8. Store: `do/chain-store.ts`, `do/do-schema.ts`, `do/do-snapshot.ts`, and any `do/` file that no zone above lists.
  9. Base: every other file (the remaining root files, `ops/ops-policy.ts`, `ops/ops-signals.ts`, and the `auth`, `db` and `oidc` packages). It imports no other server zone.
  - Two type-only imports point upward, for RPC typing: the base and the data layer may import types from the object.
  - A new file under `do/` lands in the store, and any other new server file in the base. Giving it a higher zone is a change to `.fallowrc.json` and this list together.
- Web (`apps/web/src`): the shell (`App.tsx`, `Root.tsx`, `pages/**`) may import the views (`dashboard/**`, `components/**`, and every other file under `src`). The views never import the shell.
- Zones match in order, first match wins, so in `.fallowrc.json` an app's listed zones stand before its catch-all zone, whatever the layer order above. A zone pattern that matches no file fails `packages/core/test/zone-lists.test.ts`. A new entry file or top-level directory that does not fit is a design question: propose the change to `.fallowrc.json` and this section together to a human.

## Quality gate (always pass before committing)

1. `check:english` → 2. `vp fmt` (oxfmt) → 3. `vp lint` (oxlint, type-aware;
   the Effect diagnostics of the former `lint:effect` gate ride along via the
   effecttsgo preset) → 4. `vp check` typecheck → 5. ImportLint → 6. fallow (baseline) → 7. React Doctor (web only, full scan, warnings block)
   → 8. **tests** (Vitest via `vp test`: crypto/core/CLI in the normal environment,
   server/DO via `@cloudflare/vitest-plugin` [formerly vitest-pool-workers];
   every suite runs on vite-plus's bundled vitest — there is no standalone
   install (the pool's `vitest/worker` / `vitest/runtime` specifiers are
   aliased to the bundled copy via `scripts/vitest-aliases.ts`;
   `packages/crypto` keeps the repo's only direct vitest pin, as the
   browser-mode module anchor)

- Respect ImportLint's `@public` directory encapsulation. If a direct import of
  an internal module feels necessary, that is a public-API design gap — consult
  a human
- Tests: server/DO via `@cloudflare/vitest-plugin` (formerly
  `@cloudflare/vitest-pool-workers`, a real workerd environment);
  crypto/core/CLI via Vitest. Do not use `bun:test`
- `packages/crypto` requires test-vector (`test-vectors/`) validation
- deepsec (`.deepsec/`) is an optional maintainer-facing review and is not part
  of the steps above. Procedure: `docs/DEEPSEC.md`. Agent invocation is
  `/deepsec` (`.agents/skills/deepsec`)

## Coding conventions

- Express errors as Effect typed errors; never swallow them. Code that silently
  eats a `catch` is forbidden
- Keep new dependencies minimal. When adding one, record the reason in the
  commit message
- **No backward compatibility before the first public release** (owner
  ruling 2026-10-06): there are no users yet, so do not keep code, wire
  fields, spec text or docs for older data, clients, servers or
  deployments. Delete superseded paths and documents instead of adding
  compat handling; a breaking change is listed in the PR, not mitigated
- **All repository text is English** (ADR-0019): user-facing strings (ADR-0017),
  comments, internal docs, test names, and commit messages / PR titles. There is
  no i18n mechanism. Exceptions are enumerated in ADR-0019 decision 2 and
  `scripts/english-exemptions.txt`; intentional non-English data carries an
  inline `english-exempt` marker. `bun run check:english` enforces this on
  every tracked file
- **All GitHub activity is English too** (ADR-0019 decision 5): commit
  messages, PR titles and descriptions, issues, review comments, and every
  other comment an agent posts. Japanese is used only in the conversation with
  the owner. `.github/workflows/english-pr.yml` enforces this for PR titles,
  descriptions and commit messages
- Domain-term renderings follow `docs/GLOSSARY.md`; cross-reference codes
  (ruling codes, `§` refs, `session-NN`) are never translated
- Pin unstable dependencies (Bun / Effect v4 / Alchemy v2 / FunStack) exactly.
  Update them deliberately in their own PR

## Reference documents

- `docs/CRYPTO_SPEC.md` — crypto spec (the single source of truth)
- `docs/AUTH_SPEC.md` — authentication & identity spec
- `docs/adr/` — design decision records
- `docs/GLOSSARY.md` — fixed English renderings of domain terms (ADR-0019)
- `docs/DEEPSEC.md` — deepsec (optional vulnerability review, outside the
  quality gate)
- License: server/web = FSL-1.1-MIT, CLI/SDK/crypto = MIT (final — ADR-0003.
  The LICENSE set and CONTRIBUTING.md [DCO] are in place)
