# maruhi self-hosting guide

How to run the maruhi server on your own Cloudflare account. The path is
the plain `cf` CLI only (the self-hosting path in ADR-0012; Alchemy is not
required).
It takes about 10 minutes; the only maruhi-specific work is creating a GitHub
OAuth App.

This guide is the source of truth for first-time setup (AUTH_SPEC §3. ADR-0014:
self-hosting is an advanced path, and the verified copy-pasteable runbook is the
minimal form). The steps were verified with a real deploy on 2026-08-10
(session 19) against wrangler 4.120; the commands were re-expressed against cf
1.0.0-beta (2026-09-30) without a fresh real deploy — see the PR for the
verification level of each command. On 2026-10-23 every `cf` command here was
checked against the help of cf 1.0.0-beta.20, again without a real deploy.
On 2026-11-18 every `cf` command here was checked against the help of cf
1.0.0-rc.1 and the deploy dry-runs (default / hosted / restore) were run,
again without a real deploy; the two commands that the release renamed are
updated below. On 2026-12-04 every `cf` command here was checked against
the help of cf 1.0.0-rc.7 and the deploy dry-runs (default / hosted /
restore) were run, again without a real deploy; no command used here was
renamed or removed in rc.2 through rc.7.

## What comes up

- **Workers**: `maruhi-server` (the API server. Effect HttpApi)
- **Durable Objects**: `ProjectChainDO` (per-project membership chain,
  encrypted data, and audit log. SQLite-backed — available on the Workers free
  plan)
- **D1**: `maruhi` (auth metadata: users, sessions, tokens, and so on)
- **cron**: daily cleanup of expired session rows

Plaintext secrets are stored nowhere (E2EE — the server keeps ciphertext only).

## Prerequisites

- A Cloudflare account (the free plan is enough)
- A GitHub account (authentication is GitHub OAuth only — AUTH_SPEC)
- Bun 1.4.4 (pinned in the repository `engines`. `cf` is a dependency)
- Node.js 22.23 or later in 22.x, 24.22 or later in 24.x, or 26.12 or later in 26.x
  (the range cf 1.0.0-rc.7 supports). `bunx cf` runs cf on the `node` it
  finds on `PATH`. With Bun alone, `cf deploy` stops with "cloudflare.config.ts
  loading is not supported on Bun"

## Steps

### 1. Clone the repository and authenticate to Cloudflare

```sh
git clone <this-repository> && cd maruhi
bun install
cd apps/server
bunx cf auth login   # authorize in the browser (in CI: CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID)
```

cf does not save your account choice between runs: if your login spans
several accounts it asks on every run. To deploy non-interactively — and
to rule out picking the wrong account — set `CLOUDFLARE_ACCOUNT_ID` in
the environment, or `accountId` in `cloudflare.config.ts` (the hosted
and restore modes below pin theirs that way).

If you do not want cf to send telemetry, set `CF_SEND_TELEMETRY=false`
in the environment (maruhi itself implements no telemetry — [CLAUDE.md](../CLAUDE.md) "say nothing").

Apart from telemetry, `cf deploy` attaches a dependency list to every Worker
it uploads: the name, requested version and installed version of each package
in the app's `package.json`. The repository's `deploy` scripts turn this off
with `CLOUDFLARE_DEPENDENCIES_INSTRUMENTATION=false`, and every `cf deploy`
command in this guide sets the same variable.

### 2. Create the D1 database

```sh
bunx cf d1 create --name maruhi
```

Write the printed database UUID into `cloudflare.config.ts` at the `DB`
binding's `id` (placeholder `00000000-0000-4000-8000-…`).

### 3. First deploy (apply migrations + pin the URL)

```sh
bun run deploy   # = bun run db:migrate && (web dashboard build) && CLOUDFLARE_DEPENDENCIES_INSTRUMENTATION=false cf deploy --no-provision
```

The deploy script always applies D1 migrations first (it resolves the database
ID from `cloudflare.config.ts`, so it still works if you rename the database)
and then deploys. drizzle's folder layout (`drizzle/<name>/migration.sql`) is
passed to `cf d1 migrations apply` via its `--dir` / `--pattern` flags.

Deploys run with `--no-provision`: `cf` never creates missing resources itself.
Every binding this project declares is provisioned deliberately (the D1 you
created in step 2 and, for the hosted / restore modes only, the ops bucket an
operator creates by hand — creating it on deploy would also skip its lifecycle
rules; the default self-host mode binds no bucket), so a deploy against a
resource that does not exist fails closed instead of pointing the app at a
surprise database or bucket.

Note the printed `https://maruhi-server.<your-subdomain>.workers.dev`
(below, `<deploy-url>` means this entire URL, including `https://`).
The GitHub OAuth callback URL is derived from this deploy URL, so **deploy before
you create the OAuth App** (OAuth is not configured yet at this point, so auth
endpoints return 503 `SetupIncomplete` — that is expected).

Optional: the dashboard's social-preview image tag (`og:image`) needs an absolute
URL, which is baked in at build time and defaults to the hosted service. To point
it at your own deployment, set `MARUHI_WEB_ORIGIN=<deploy-url>` in the environment
when you run `bun run deploy` (it only affects link previews; nothing else reads it).

### 4. Create a GitHub OAuth App

Create one at https://github.com/settings/applications/new:

| Field | Value |
|---|---|
| Application name | Anything (example: `maruhi (self-hosted)`) |
| Homepage URL | The deploy URL from step 3 |
| Redirect URI (older forms call it "Authorization callback URL") | `<deploy-url>/auth/github/callback` — register **exactly one** and leave "Allow wildcard matching" unchecked (the callback origin is fixed per deployment) |
| Enable Device Flow | **Leave unchecked** (recommended). maruhi does not use it: CLI login goes through the same browser OAuth flow as web login (AUTH_SPEC §4), so enabling it only widens the OAuth App's surface |
| Expire user access tokens (newer forms) | Either setting works. maruhi uses the GitHub access token once, immediately, to read your identity and then discards it — it never stores the token or reads `refresh_token` — so leaving expiry **on** is the safer default |

After creating it, copy the client_id and issue a client_secret with
"Generate a new client secret".

### 5. Register client_id / client_secret

Register both as Workers Secrets (**do not write them into the repository or
config files**. client_id is public information, but routing registration through
secrets means you never have to edit `cloudflare.config.ts` and redeploy —
AUTH_SPEC §3-2):

```sh
bunx cf workers secrets update GITHUB_CLIENT_ID --type secret_text --worker maruhi-server
bunx cf workers secrets update GITHUB_CLIENT_SECRET --type secret_text --worker maruhi-server
```

(Without `--text`, the command prompts for the value with masked input, or
reads it from a pipe, so the value stays off the process argv and out of shell
history. Never pass the value with `--text`. `--worker` is required: the
command does not read the Worker name from `cloudflare.config.ts`.) The update
takes effect immediately (no redeploy).

### 6. Smoke-check

```sh
curl <deploy-url>/auth/config
# → {"githubClientId":"<your-client-id>","signupPolicy":"open"} means the OAuth App is set up
#   (200 means both client_id and client_secret are registered; it does not cover the
#   rate-limit bindings — step 7's `maruhi login` exercises those)
# → 503 {"_tag":"SetupIncomplete",...} means a secret registration from step 5 was skipped
#   (list registered secrets with `bunx cf workers secrets list --worker maruhi-server` — values are not shown)
```

### 7. Connect from the CLI

```sh
maruhi config set server <deploy-url>
maruhi login          # approve the request in your browser (the CLI shows a confirmation code)
maruhi key generate   # first time only: generate the master key + issue a recovery code (on a human's machine)
```

From there: `maruhi project init` → `maruhi env create` → `maruhi push` / `maruhi run`.

## Server key setup (optional — required for `maruhi server grant`)

Needed only if you use server-side key wrap (CRYPTO_SPEC §9 — the owner of a
project explicitly runs `maruhi server grant` to disclose that environment's DEK
to the server). Skip this entire section if you do not (everything else still
works with the secret unset, and the server remains a ciphertext store).

### Register the key seed

Generate 32 bytes of randomness as hex (64 characters) and register it as a
Workers Secret named `SERVER_ENC_KEY_SEED`:

```sh
openssl rand -hex 32 | tr -d '\n' | bunx cf workers secrets update SERVER_ENC_KEY_SEED --type secret_text --worker maruhi-server
```

The value is the seed of the server's X-Wing (MLKEM768-X25519) keypair: the
server imports it directly as the private key and computes the public key from
it (CRYPTO_SPEC §9). The seed is private-key material, so **do not keep a local
copy** (pipe it straight into registration; do not leave it in shell history or
a file).

When the worker first loads the key it decapsulates one fixed X-Wing
known-answer vector. If the runtime gives a different result, it logs
`the X-Wing known-answer self-test failed` and refuses every server-key
operation, as if no seed were set. The worker needs the
`webcrypto_modern_algorithms` compatibility flag, which the shipped
configuration already sets.

### Record the fingerprint (the comparison baseline)

After registration, read the server-key fingerprint (FP) and store it somewhere
safe:

```sh
curl <deploy-url>/auth/config
# → {"githubClientId":"...","serverKeyFingerprintHex":"<32-char hex>","serverEncPubHex":"<2432-char hex>"}
```

Before disclosing anything, `maruhi server grant` shows the FP of the key the
server distributes as a 12-word phrase and asks the owner to confirm it
(CRYPTO_SPEC §9 confirmation ritual). That comparison baseline is this recorded
value (non-interactive runs pass `--expect-fingerprint <32-char hex>`).
The point of this step is to record it right after deploy, while the path is
still trustworthy.

> **Caution**: do not take a fresh value from `/auth/config` at grant time and
> pass it straight to `--expect-fingerprint`. That turns the check into
> "the server's claim versus the server's claim" (self-referential) and the
> ritual becomes meaningless.
> Fetching it right after deploy is intended as a trust-on-first-use anchor,
> which is a different act from re-fetching it at grant time. The only value you
> may pass is one you recorded out of band.

### Changing the seed = changing the server key

Putting a new `SERVER_ENC_KEY_SEED` changes the server key itself (wraps addressed
to the old key will not open under the new one, and the FP changes too). If you
change it while any project already has a grant, re-run `maruhi server revoke` →
`maruhi server grant` on each of those projects (revoke forces a rotation of
every environment — CRYPTO_SPEC §7).

## Sign-up policy (optional — who may create accounts)

**The default is `open` and matches the behavior maruhi has always had: anyone
who can reach your deployment URL and complete GitHub login gets an account.
If that is what you want (typical for a personal or small-team deployment),
skip this entire section — there is nothing to configure.**

The server reads a deployment-wide `signupPolicy` (AUTH_SPEC §3) with three
values:

| Value | Meaning |
|---|---|
| `open` (default) | Anyone can sign up. No settings row needed |
| `invite` | New accounts require a sign-up invite code (below). Existing accounts are unaffected |
| `closed` | No new accounts at all. Existing accounts are unaffected |

The gate only blocks **account creation**: sign-in for existing users, token
verification, project invites, and recovery are never affected. A denied sign-up
creates no rows and is recorded as an `auth.signup_denied` audit event (visible
in D1 — the operator's view).

### Changing the policy

The policy lives in the `deployment_settings` D1 table. There is deliberately no
admin UI or settings endpoint — change it with `cf` (takes effect
immediately, no redeploy):

```sh
cd apps/server
bunx cf d1 query $(bun scripts/d1-id.ts) --sql \
  "INSERT INTO deployment_settings (key, value, updated_at) VALUES ('signup_policy', 'invite', unixepoch() * 1000) \
   ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;"
```

(`cf d1` subcommands take the database ID, not its name — `bun scripts/d1-id.ts`
prints the ID configured in `cloudflare.config.ts`.)

Verify with `curl <deploy-url>/auth/config` — the response reports the effective
`signupPolicy`. **A mistyped value is treated as `closed` (fail-closed)**: a typo
never silently opens sign-ups, but it does deny new accounts until you fix it,
so always check `/auth/config` after changing the value.

### Issuing sign-up invite codes (`invite` mode)

Codes are single-use, expire after 7 days by default, and only permit account
creation (they carry no project, org, or role). Only the SHA-256 hash is stored;
the raw code is shown once at issuance. Issue one with the bundled script:

```sh
cd apps/server
bun run scripts/issue-signup-invite.ts --origin <deploy-url> [--days 7]
```

The script prints the code, the sign-up link to send to the invitee
(`<deploy-url>/auth/github/start?signup_code=…` — the link carries the code),
and the `cf d1 query` command that registers the hash. Send the code or
link over a private channel. The invitee signs up in the browser first, then
runs `maruhi login`.

Notes:

- A code is consumed in the same transaction that creates the account — a failed
  sign-up never burns a code, and signing in as an **existing** user never
  consumes one.
- Under `open`, presented codes are ignored (not consumed).
- Inviting someone to a **project** (`maruhi invite create`) is separate: under
  `invite` they also need a sign-up invite code (sent separately) before they
  can accept.
- To revoke an unused code, delete its row (the issuance script prints the
  command).

## Tenant quotas (project count and per-project storage guard)

**The defaults are far above realistic use, and nothing needs configuring.
Read this section if you want to know what the server refuses and why, or if
you run a large multi-tenant deployment and want to change the values.**

The server enforces two deployment-wide acceptance limits on top of the
per-project limits in AUTH_SPEC §12-8 (environments, variables, versions, …).
Both are **server acceptance policy, not part of the cryptographic protocol**:
they are plain constants in `apps/server/src/policy.ts`, raising or lowering
them never invalidates existing chains, and a change takes effect on the next
deploy. Exceeding a limit always fails with a typed error — nothing degrades
silently.

| Limit | Default | Constant | Error |
|---|---|---|---|
| Active projects per organization | 100 | `MAX_ACTIVE_PROJECTS_PER_ORG` | 429 `ProjectLimit` on `POST /projects` |
| Per-project Durable Object storage | warn at 8 GB, reject at 9 GB | `DO_STORAGE_WARN_BYTES` / `DO_STORAGE_REJECT_BYTES` | 422 `DataLimitExceeded` with `resource: "project-storage-bytes"` |

One of the AUTH_SPEC §12-8 limits has a platform ceiling to know before you
raise it: an environment's current values (the latest version of each active
variable) may hold at most **8 MiB** of ciphertext in total
(`MAX_ENVIRONMENT_CIPHERTEXT_BYTES`; a push past it fails with 422
`DataLimitExceeded`, `resource: "environment-ciphertext-bytes"`). A pull or a
workload lease returns all of them in one Durable Object RPC result, values
travel as hex, and Workers refuses an RPC result above 32 MiB, so an
environment holding more than about 15.9 MiB cannot be read at all. 8 MiB
keeps such a response near half that frame, leaving the rest for the
variables' statements (a lease returns the chain in a separate RPC result).
Raising it shrinks that room; raising it past about 15 MiB makes full
environments unreadable.

The project chain has the same ceiling (CRYPTO_SPEC §6.4): at most 10,000
entries and **12 MiB** of canonical bytes (`MAX_CHAIN_ENTRIES` /
`MAX_CHAIN_TOTAL_CANONICAL_BYTES`; an append past either fails with 422
`ChainCapacityExceeded`). The chain fetch and a lease each return the whole
chain in one RPC result, and a chain at 12 MiB serializes to about 14.6 MB.
Raising either cap has two costs. The frame: a chain of small entries stops
fitting one RPC result from about 26 MiB. The memory: a lease holds the chain
and the environment's values in the worker while it writes the response — about
39 MB with both default caps reached (measured), out of a 128 MB isolate that
concurrent requests share — so raising the byte cap or the 8 MiB environment
cap grows every large lease's footprint. Lowering it never invalidates a
chain, but a chain already above the new value accepts no further append —
not even a member removal or a rotation.

### Projects per organization

- Counts every `projects` row of the organization (there is no project deletion
  API yet, so every project ever created is "active"). Today every user has
  exactly one personal organization, so in practice this is **100 projects per
  user**.
- Only a **new** project creation is refused. Re-running `maruhi project init`
  for a project that already exists (for example to repair a crash between the
  chain commit and the D1 row insert — AUTH_SPEC §11-3) always succeeds, even
  when the organization is at the limit.
- The check is best-effort: two `init` calls racing at exactly the limit can
  both succeed. This is an acceptance policy, not a security boundary.

### Per-project storage guard (why 9 GB)

Each project lives in one Durable Object whose SQLite database has a hard
platform ceiling of **10 GB**. At that ceiling SQLite returns `SQLITE_FULL`
on every insert. Value reads record an audit row, so they fail there (see
below), and while the platform still lets a bare `DELETE`
through, every maruhi deletion also **inserts** rows in the same transaction
(the tombstone statement or the chain entry, and the audit events), so **maruhi's own deletes fail
too** — a project at the ceiling cannot free space by itself, and the operator
has no tool to reach into Durable Object storage either. The guard exists so a
project never gets there. It reads the measured database size (`databaseSize`)
on every write that adds content and:

- at **8 GB** logs one static warning line per Durable Object instance (no
  project id, no user id — see "Operational logs" below) and keeps accepting
  writes. The size is also observed (never rejected) on value pulls and
  workload leases — the reads that append audit rows — so a pull-heavy project
  whose growth is almost entirely `var.read` still produces the warning before
  it reaches the rejection threshold;
- at **9 GB** rejects writes that add content — pushing values, creating,
  renaming or re-declaring variables, creating or renaming environments,
  registering DEK wraps, adding members, granting server access and changing
  the schema policy — with 422 `DataLimitExceeded` (`project-storage-bytes`).
  Minting a sealed value proposal (`maruhi ci rotate`) is refused too, as 422
  `RotationProposalRejected` (`storage-limit`), and the job's pre-flight gets
  the same answer, so it stops before it touches the issuer.

What **keeps working** above 9 GB, by design (AUTH_SPEC §12-8 lists these
explicitly): all reads (`maruhi pull` / `maruhi run`, older versions' values,
chain fetch, audit log, the owner's `maruhi project export` — members can take
their values out), all deletions (environments, variables, DEK wraps), member
removal, server-access revocation, role changes, epoch rotation (with the
staged wrap uploads it commits — AUTH_SPEC §12-12; they are bounded by a 256 MiB
per-project staging cap), workload
leases, head attestations, periodic checkpoints, and rejecting or listing the
sealed proposals already stored (accepting one needs a push, which is refused). The 1 GB between the rejection threshold
and the platform floor absorbs the bookkeeping those operations still write.
One read is guarded as if it were a write: fetching the **audit head**
(`GET /projects/:id/audit-head`, and checkpoints that notarize it) lazily
materializes a hash column proportional to the audit log, so it is refused above
9 GB only while that column lags behind the log; once current, it reads freely.
An export is never refused for it: it brings the column current only below
9 GB (checked before each step of about 2 MB) and otherwise leaves it as it
is, with `null` as the audit head in its trailer — the destination derives
it.

The band between 9 GB and the 10 GB floor is a **grace period for moving
out**, not a permanent read-only state. At the floor every read that appends an
audit row — value pulls, older versions' values, workload leases, exports —
fails with that row instead of being served unrecorded: no member can be
removed there either, and an untraceable read by someone you cannot remove is
worse than no read.

The audit log is append-only and never pruned (AUDIT_SPEC §5.3), so on a busy
project the dominant growth is `var.read` rows from pulls. The guard is the
safety net for that growth; there is no per-tenant audit quota. Two of the
operations that stay open above 9 GB are not constant-size: pulls keep adding
`var.read` rows (one row per value pull of an environment, listing the
variables it returned — AUDIT_SPEC §3.3), and removing a member or revoking
server access writes `rotation.recommended` rows listing every variable
(including deleted ones) that the departing party could have read — one row
per environment per chunk of up to 1,000 variables, so the enumerated-pair
count is proportional to the project's variable history rather than a fixed
number. Both are deliberate (exit path and
security remediation) and sized well inside the 1 GB headroom for realistic
projects; the warning band exists to give you time before they matter.

Deleting really does bring the measured size down: Durable Object SQLite
reclaims pages on `DELETE` (verified in workerd — `databaseSize` shrinks back
after a delete; `VACUUM` is not available to the application, so this relies on
platform behavior).

**Changing the thresholds**: edit the two constants and redeploy. Keep
`DO_STORAGE_REJECT_BYTES` below 10 GB — the guard is the only thing standing
between a project and the unrecoverable-by-tenant `SQLITE_FULL` state. The
values are decimal gigabytes (10^9 bytes), which is conservative under either
reading of the platform's "10 GB".

### Operational logs

The warning and rejection lines are **static messages**: they carry no project
id (a project id is effectively a capability — AUTH_SPEC §11-2) and no user
id. To find out which project is affected, use the Durable Object id in the
Workers Logs / `wrangler tail` event envelope (cf has no tail command in the
beta — wrangler remains installed for this): it is `idFromName(projectId)`,
so you can compute it for a project a tenant reports and compare, but the log
line itself never reveals the project. The hourly operations job (see
"Backups and operations" below) additionally reports the **number** of projects
in the warning and rejection bands as an aggregate signal; the log line remains
the place to look for the affected Durable Object.

## Backups and operations (optional)

**Nothing in this section is required.** A plain `cf deploy` keeps
working exactly as before; the features below are opt-in for operators who want
backups and alerting. Enabling them never changes what tenants can do — the
product API and its acceptance rules are untouched.

### What you get for free

- **D1 Time Travel** — point-in-time recovery for the last 30 days (7 days on
  the Free plan) is always on, at no cost:
  `bunx cf d1 time-travel get-bookmark $(bun scripts/d1-id.ts) --timestamp <RFC3339>`
  returns a bookmark,
  `bunx cf d1 time-travel restore $(bun scripts/d1-id.ts) --bookmark <bookmark>`
  restores it
  **in place** (destructive; in-flight queries are cancelled).
- **Durable Object durability** — project contents live in replicated
  Durable Object storage. There is no platform-provided export or PITR for it,
  which is why the application-level snapshot below exists.

### Recommended: periodic D1 export

Run `bun scripts/d1-export.ts --output <file>` on a schedule
(it blocks other requests to the database while it runs, so pick a quiet
hour). The script calls the D1 export API directly — cf has no `d1 export`
command — so it reads `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` from
the environment rather than a `cf auth login` profile. Encrypt the dump with
a key you control (e.g. `age`), and keep it outside the Workers account. The export contains only what D1 contains: user
rows, session and token **hashes**, and the authentication audit log — no
secret values, which never reach the server in plaintext. The reference
workflow used for the hosted service is
`.github/workflows/ops-backup.yml` (disabled unless the repository variable
`OPS_BACKUP_ENABLED` is `true`). The API token it needs is **D1: Edit** plus
**Workers R2 Storage: Edit** (account scope): the export fails with
`Authentication error [10000]` under D1: Read, and `r2 object put` returns 403
under the bucket-scoped "Workers R2 Storage Bucket Item" permission. Prefer an
*Account* API token over a user token for CI, and allow a few minutes for
permission edits to propagate.

#### Restoring a D1 export

A D1 export writes each table as `CREATE TABLE` followed by its
`INSERT`s, in table-creation order — so child tables (e.g. `api_tokens`, which
references `users`) appear **before** their parents, and the leading
`PRAGMA defer_foreign_keys=TRUE` is not honoured by the import path. Importing
the dump as-is fails with `no such table: main.users`. Reorder it first:

```sh
age -d -i <keyfile> -o d1.sql d1/<timestamp>.sql.age       # decrypt (operator machine)
bun scripts/reorder-d1-dump.ts d1.sql d1.ordered.sql       # from apps/server
bunx cf d1 create --name maruhi-restored                   # a NEW database — never import over a live one
bun scripts/d1-import.ts <new-database-id> --file d1.ordered.sql
rm d1.sql d1.ordered.sql                                    # the decrypted dump is operator data — do not keep it around
```

`d1-import.ts` calls the D1 import API directly, so it takes the same
`CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` environment variables as the
export. The reorder script puts every `CREATE TABLE` first, then the
`INSERT`s in foreign-key order (parents before children), then the indexes,
and drops `BEGIN`/`COMMIT`.
Compare per-table `select count(*)` against the source afterwards (a few tables
per statement — D1 caps the number of terms in a compound `SELECT`), then point
the `DB` binding's `id` in `cloudflare.config.ts` at the new database and
redeploy.

### Optional: project snapshots to R2 and trip-wire alerts

The server ships an hourly cron job (the second entry in `triggers.crons`)
that does two things **only when the corresponding binding or secret is
configured**, and is otherwise a no-op:

1. **Snapshots of every project Durable Object to an R2 bucket** — binding
   `OPS_BACKUP_BUCKET`. Each project is written as one gzip-compressed NDJSON
   object under `do/<durable-object-id>/<timestamp>.ndjson.gz`. The key uses
   the Durable Object id (the one-way image of the project id), never the
   project id itself. Contents are exactly what the Durable Object holds:
   ciphertext, the membership chain, wrapped DEKs, metadata statements and the
   audit log — the operator learns nothing from the copy that the Durable
   Object did not already reveal, and no extra encryption layer is applied
   (R2 encrypts at rest; keep the bucket private). Unchanged projects are
   skipped for up to 7 days; retention is your bucket's lifecycle rule.
2. **Trip-wire alerts** — secret `OPS_ALERT_WEBHOOK_URL`. The job evaluates a
   fixed set of aggregate signals (GitHub token requests per hour, CLI login
   flow capacity reached, sign-up denials, login-failure suppression markers,
   projects in the storage warning / rejection bands, stale or failing
   snapshots) and POSTs a JSON body `{ service, at, events, text }` to the URL
   on every state change. The body carries **signal names and numbers only** —
   no project ids, user ids or tokens. Without the secret, firing signals are
   written to Workers Logs as static lines instead.

To enable both on your deployment:

```sh
# 1. Create the bucket (requires R2 to be enabled on the account) and a retention rule
#    (the bucket also comes with a default 7-day "abort incomplete multipart" rule).
#    These three run without --mode on purpose: the hosted mode's ACCOUNT_ID pin
#    only becomes your account at step 2, so cf prompts for the account here —
#    or set CLOUDFLARE_ACCOUNT_ID to yours to skip the prompt.
bunx cf r2 buckets create --name maruhi-ops-backup
bunx cf r2 buckets lifecycle update maruhi-ops-backup --rules '[{"id":"retain-35d","enabled":true,"expire_objects":{"days":35},"abort_multipart_uploads":{"days":1}}]' -f
bunx cf r2 buckets domains managed get maruhi-ops-backup   # must say public access is disabled

# 2. Deploy the `hosted` mode, which adds the R2 binding, Workers Logs and a
#    higher CPU limit for large snapshots (see `case "hosted"` in
#    cloudflare.config.ts; put your D1 database ID and your account ID
#    (the ACCOUNT_ID constant the hosted and restore modes pin) there. The hosted mode
#    binds its secrets from your account's Secrets Store (ADR-0012
#    revision 3): put your default store's ID in the SECRETS_STORE_ID
#    constant in cloudflare.config.ts and deposit the same values in that
#    store under the same names (dashboard → Secrets Store, or the Secrets
#    Store API), before or after the deploy — until they are deposited the
#    new Worker answers 503 SetupIncomplete).
#    Note: the hosted mode publishes a separate Worker, `maruhi-server-hosted`
#    (named explicitly in cloudflare.config.ts) — the restore worker binds to that name.
#    Workers Logs is enabled there with invocation logs turned OFF: the default
#    invocation log records request URLs, which carry project ids (capabilities)
#    and OAuth codes — keep `observability.logs.invocationLogs: false` and
#    `observability.redactQueryString: true` (drops query strings from any
#    URL that does reach logs or traces)
#    (run from apps/server; the operators' own hosted deployment applies
#    migrations through Alchemy instead — ADR-0012 revision 2)
bunx cf d1 migrations apply $(bun scripts/d1-id.ts hosted) --mode hosted --dir drizzle --pattern 'drizzle/*/migration.sql'
CLOUDFLARE_DEPENDENCIES_INSTRUMENTATION=false bunx cf deploy --mode hosted --no-provision
# Deposit GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and (optionally)
# OPS_ALERT_WEBHOOK_URL and SERVER_ENC_KEY_SEED (the last only if this
# deployment uses the server-key features — CRYPTO_SPEC §9) in the
# Secrets Store named by SECRETS_STORE_ID, under exactly those names
# (see step 2's comment above)
```

The hourly job records its progress in the D1 tables `ops_backups`,
`ops_counters` and `ops_state`. They are operator state, not audit log: the
audit log (`AUDIT_SPEC.md`) never receives operational events.

### Restoring a project snapshot

Restores are an operator-only path with **no HTTP surface**: a separate,
temporary Worker (the `restore` mode of `cloudflare.config.ts`) polls the
bucket for job files and writes the result back to the bucket. It can only
write into an **empty** Durable Object — there is no path that overwrites a
live project.

```sh
# Deploy the restore worker only for the duration of the operation
CLOUDFLARE_DEPENDENCIES_INSTRUMENTATION=false bunx cf deploy --mode restore --no-provision
# Ask for a restore (target "drill" restores into a scratch namespace for rehearsals)
echo '{"objectKey":"do/<id>/<timestamp>.ndjson.gz","target":"production"}' > job.json
bunx cf r2 objects put restore/jobs/job-1.json --mode restore --bucket-name maruhi-ops-backup --file job.json --content-type application/json
# Within a minute the job is claimed (moved to restore/running/) and the result appears;
# compare it with the snapshot's trailer line. A job left under restore/running/ with no
# result means the worker died mid-restore: check the target DO before resubmitting
bunx cf r2 objects get restore/results/job-1.json --mode restore --bucket-name maruhi-ops-backup --text
# Remove the restore worker again
bunx cf workers delete maruhi-restore --mode restore --force
```

The result reports the restored chain head, the audit head hash and per-table
row counts; the snapshot's last line (its trailer) carries the same values for
comparison (`bunx cf r2 objects get <objectKey> --mode restore --bucket-name maruhi-ops-backup | gunzip | tail -1`).
The trailer's `auditHeadHashHex` is `null` when the snapshot was taken before
the audit-head column had been materialized; in that case compare the restored
value with the live project's `GET /projects/:id/audit-head` (or recompute it
from the audit rows — `maruhi audit reconcile` does the same computation).
A restore stores the derived audit heads only while the project is below the
9 GB storage guard; past it, every row is still checked and the result still
reports the audit head, but no further heads are stored (AUTH_SPEC §11-7).
The snapshot's schema version must match the deployed server —
deploy the matching version first if it does not.

### Migrating a project from another maruhi (export / import)

A project is portable by construction: its id is the genesis hash, its
membership is a signed chain every client verifies, its values are
ciphertexts, and its audit log lives in the same Durable Object. Moving one
from the hosted service (or any other deployment) to yours is an **export
by the project's owner** and an **import by you, the operator**, over the
restore path above (AUTH_SPEC §11-6; the design is
`docs/notes/pf3-design.md`).

**1. The owner exports** (any machine logged in to the source deployment;
chain role owner):

```sh
maruhi project export --server https://my.maruhi.app --project <project-id> --out acme.ndjson.gz
```

This writes two files: the snapshot (`acme.ndjson.gz` — the same gzip NDJSON
the backup job produces, fetched page by page; ciphertext, the chain, wrapped
DEKs, statements and the audit log, never a plaintext) and the identities
companion (`acme.ndjson.gz.identities.json` — the current members' GitHub
ids, keyed by the user ids the chain names). The command prints the chain
head and the row counts, cross-checked against the verified chain; the
source records `project.exported` in the project's audit log. Export after
the last write: a member whose client verified a newer head than the file
carries refuses the destination (CRYPTO_SPEC §6.3).

**Before you import.** The restore path runs in the *production* Durable
Object and reads the snapshot from the ops bucket, so the deployment that
receives the project must be the `hosted` mode of `cloudflare.config.ts`
(the R2 binding plus your own D1 id — see "Optional: project snapshots to
R2" above); the plain `maruhi-server` worker has no bucket binding and
answers every import job with `no-bucket`. The `restore` mode's `DB`
binding must point at the same D1 id as your `hosted` mode (edit both ids
in `cloudflare.config.ts` before deploying either). And import only from an
owner you trust: the identities file decides which GitHub accounts become
which chain members — the worker confirms every listed id against the
restored chain (a non-member is refused, and only an owner's export attaches
a project), but it cannot tell whether the GitHub id next to a member's
chain id is really that person.

**2. You import** with the restore worker, adding `identitiesKey` to the job:

```sh
bunx cf r2 objects put import/acme.ndjson.gz --mode restore --bucket-name maruhi-ops-backup --file acme.ndjson.gz
bunx cf r2 objects put import/acme.identities.json --mode restore --bucket-name maruhi-ops-backup --file acme.ndjson.gz.identities.json --content-type application/json
CLOUDFLARE_DEPENDENCIES_INSTRUMENTATION=false bunx cf deploy --mode restore --no-provision
echo '{"objectKey":"import/acme.ndjson.gz","target":"production","identitiesKey":"import/acme.identities.json"}' > job.json
bunx cf r2 objects put restore/jobs/import-acme.json --mode restore --bucket-name maruhi-ops-backup --file job.json --content-type application/json
bunx cf r2 objects get restore/results/import-acme.json --mode restore --bucket-name maruhi-ops-backup --text
bunx cf workers delete maruhi-restore --mode restore --force
```

The job restores the Durable Object exactly like a snapshot restore (only
into an empty one; compare the result with the trailer the owner's command
printed) and then provisions D1 in one atomic batch: a `users` row **with
the chain's user id** and the matching `linked_identities` row for every
member, a personal org for each, the `projects` row under the exporting
owner's org, and the membership projection. The result's `identities`
field reports `provisioned` with the counts, or a static refusal:
`identity-conflict` (a GitHub id in the file is already linked to a
different account on your deployment — that person logged in before the
import; remove that account and resubmit the same job: the restored
project is kept and only the D1 step reruns, and that result reads
`"status": "failed", "code": "not-empty"` for the Durable Object half with
`"identities": { "kind": "provisioned", … }` for the D1 half),
`user-id-taken`, `project-exists` (the project row here belongs to someone
who is not an owner on the project's chain), `exporter-missing`,
`identity-not-member` / `exporter-not-owner` (the file names an id the
snapshot's chain does not confirm), `identities-stale` (the companion was
read at another chain head than the file's — re-run the export so both
come from the same state), `identities-missing` / `identities-malformed`,
`db-unavailable`
(the restore mode has no `DB` binding), `db-error` (D1 refused the batch —
resubmit). Look at the identities file before placing the job: it decides
which GitHub accounts become which chain members.

Every refusal above is asked **before the Durable Object is touched**: the
worker verifies the snapshot's chain itself (a file whose chain the server
would not load is `"code": "snapshot-chain-invalid"`), confirms the
companion against it, and classifies D1 read-only; a refused job reads
`"status": "failed", "code": "import-refused"` with the reason under
`identities`, and your deployment is exactly as it was. To see what an
import would do without doing it, submit the same job with
`"target": "drill"`: the result's `identities` reads `"kind": "rehearsed"`
with the counts (members to create, members already here, whether the
project row exists) and nothing is provisioned.

**3. After the import** — what the file does not carry:

- **Logins**: every member runs `maruhi login --server <your url>`; their
  GitHub login resolves to the chain's user id, so their devices, roles and
  scopes are what the chain says. Sessions and API tokens are not carried
  (issue new ones)
- **The server key**: the source server's `grant_server` wraps are useless
  here (your server has its own key). The owner runs
  `maruhi server revoke <source fingerprint>` and `maruhi server grant` for
  yours, then `maruhi env rotate` on the environments the source key could
  open (the source operator still holds wraps of those epochs — rotation
  retires them). CI leases work once the grant exists
- **Recovery and reserve keys**: the recovery ledger and guardian shares
  live in the source's D1; members set recovery up again
  (`maruhi key recovery`, `maruhi key reserve`, `maruhi guardian add`)
- **Pending invitations and device-add requests** are gone (re-invite);
  the advisory device registry rebuilds itself on each login
- **Ops state** (backup records, counters) starts fresh

**The order that never leaves two writable copies.** Freeze the source
*before* the export: the owner marks the source project as a mirror of
the destination
(`maruhi mirror mark --server <source url> --project <id> --source <your url>`).
From that moment every write on the source answers `mirror-read-only`
(that is the members' signal to switch), reads keep working, and the
export is of a frozen state by construction — nothing can land on the
source after it. Then export, import, and have members log in to the
destination and point the CLI at it. If the import fails and you want the
source back, promote it again (`maruhi mirror promote --server <source url>
--force` — the guard refuses without `--force` while the destination
answers). Once the destination is live, the frozen source can stay as its
mirror and be synced from it as a fallback (see "Running a mirror" below);
the first sync from the destination replaces the source's content with the
destination's replica and keeps the rows the source appended that the
replica does not carry, re-appended after it.

If the source was *not* frozen first and writes continued after the
export, do not re-import — the Durable Object refuses a second restore
(`not-empty`). Mark the *imported* project as a mirror of the source
(`maruhi mirror mark --server <your url> --project <id> --source <source url>`),
run `maruhi mirror sync --server <source url> --mirror <your url> --project <id>`
to bring the newer state in, then `maruhi mirror promote --server <your url>`
to make it the primary. A re-run of the import job on the same deployment
provisions only the members added since (the project row and the existing
accounts are kept; any owner on the chain may export the fresh companion),
so a member who joined after the first import can be brought in that way.

The hosted service keeps the project until the owner asks for its removal;
the audit log on both sides shows the export.

### Running a mirror (a read replica for when the primary is down)

A mirror is a second deployment — yours — that holds a verified copy of a
project and answers `maruhi run`, `maruhi pull`, `ci run` and `ci sync`
when the primary cannot. It accepts no writes (pushes and chain changes wait
for the primary), serves CI leases under its own server key once the owner
grants it, and can be promoted to the primary by the owner if the primary is
gone for good (AUTH_SPEC §11-7, CRYPTO_SPEC §9.2; design
`docs/notes/pf2-design.md`).

**1. Bootstrap** = the migration above, minus the switch: generate a
distinct `SERVER_ENC_KEY_SEED` for the mirror (two deployments with one key
can open each other's grants, and the CLI refuses to mark a source that
publishes this server's key), the owner exports the project, you import it into your deployment
with the identities companion, members log in there once (`maruhi login
--server <mirror>`), and the owner marks the project as a mirror of the
primary:

```sh
maruhi mirror mark --server https://mirror.example.com --project <project-id> --source https://my.maruhi.app
```

From this point the project on your deployment refuses writes
(`Forbidden (mirror-read-only)`) and shows the mark in `maruhi mirror status`.

A replica is staged beside the mirror's live copy until it commits, so the
mirror needs about twice the project's size: under the 9 GB storage guard
("Tenant quotas"), a project above about 4.5 GB cannot be mirrored.

**2. Keep it current** — any admin runs, by hand or from a cron (always
from the primary: mirrors form a star, since a mirror that itself syncs
renumbers its own audit rows at every commit and cannot be another mirror's
source; a frozen former primary is a source only until it first syncs back):

```sh
maruhi mirror sync --server https://my.maruhi.app --mirror https://mirror.example.com --project <project-id>
```

The command exports the project from the primary (your session there; the
export needs the owner role) and uploads the pages to the mirror (your
session there — from a cron, `MARUHI_TOKEN` / `MARUHI_TOKEN_ORIGIN` for the
primary and `MARUHI_MIRROR_TOKEN` for the mirror). The mirror accepts a
replica only if it extends what it already holds; the result names both
heads and how many of the mirror's own audit rows (the reads and leases it
served) were re-appended after the replica's. When the primary's chain
head, audit seq and mutation counter are the ones the last sync brought
(and the mirror still holds that head), the command uploads nothing and
says the mirror is current — two status reads, no chain download — so a
cron can run it every few minutes. The command refuses to replicate from a
server that is not the mirror's recorded source (a cron left pointing at a
former primary after a failover): sync from the recorded source, re-point
the mirror, or pass `--force`. It also refuses a server that is itself a
mirror of another origin (sync from that origin — the star above); a server
frozen as a mirror of this one is a source whatever it replicated before;
`--force` overrides. A replica that lands behind the chain the primary
served before the export, past the chain it serves after the commit, or on
another chain altogether is reported as a rollback or a fork at the primary
and fails the command, so a cron sees it. `maruhi mirror status` compares the two at any time
(and reports the mirror's head alone while the primary is down); it fails
too when the mirror's head is on another chain than the primary's (so a
cron's "is my mirror usable" check sees that as well), saying whether the
copy is a mirror of this primary, a promoted copy that diverged, or a
mirror of another deployment. Across a
sync the mirror keeps its own lease windows and rate limits, merges the
primary's live first-come token bindings into its own (expired ones are
dropped on both sides), and keeps the audit rows of the reads and leases it
served.

**3. Use it**: members set `maruhi config set mirror https://mirror.example.com`
(or pass `--mirror` to `run` / `pull`; CI workflows pass `--mirror` to
`ci run` / `ci sync`). The command warns when no session for the mirror is
stored on that machine: log in there now (`maruhi login --server <mirror>`)
and rehearse with `maruhi pull --server <mirror>` — a login is not possible
once the primary is the reason you need the mirror. The primary is always
tried first; when it does not answer (no response, no headers within 30
seconds or no complete answer within three minutes, a 500, a gateway
error) the read is retried against the mirror and the CLI says so on
stderr. Before the retry the CLI reads the mirror's mark: a copy that was
promoted, or that mirrors another deployment, is not read (confirm a
promotion with an owner before pointing `config set server` at the copy —
a mirror's own word never moves a member's writes).
Everything is verified as usual — a mirror that is behind what the member
already verified is refused, not silently used. An answer of the primary
about the read (a 403, a 404) is never retried.

**4. CI leases from the mirror**: the owner grants the mirror's server key
on the primary — `maruhi server grant --key-from https://mirror.example.com
--environments <ids> --lease-policy <file>` (the same fingerprint ceremony,
against the mirror's `/auth/config`) — and the next sync brings the grant
and the wraps to the mirror. The mirror's lease policy is its own (a
distinct audience is fine: `ci run --mirror <url>` requests a second OIDC
token with the mirror's origin as audience unless `--audience` is given).

**5. Promotion**: if the primary will not come back, the owner runs
`maruhi mirror promote --server https://mirror.example.com --project <id>`
(the mark is removed; the mirror accepts writes) and members set
`config set server` to it. The command looks at the primary first: a
primary that already holds the project as a mirror of this deployment is
frozen (the planned order below) and the promotion goes through; one that
holds it as a mirror of **another** deployment is refused — the primary
moved there, so re-point this mirror at it with `maruhi mirror mark
--server <mirror> --source <new primary>` (a mark naming another source
re-points a marked project in place; the project stays frozen throughout)
and sync from there; one that still holds it writable is refused —
promoting beside a live primary leaves two writable copies — and one
nothing answers at (a probe of its public
`/auth/config`; any HTTP answer, even an error, counts as alive, so a
gateway's 52x in front of a dead worker still counts as alive — pass
`--force` then) lets the promotion through. The **planned failover**, which
loses no write: mark the primary as a mirror of the new one (it freezes),
run one last `maruhi mirror sync` from it, then promote — the promotion
refuses, without `--force`, while the frozen primary holds chain entries
the mirror lacks (the last sync was skipped), and refuses a frozen primary
whose head is behind the mirror's and not on its chain, or at its height
on another chain (a fork — decide with `maruhi project verify` on both). A frozen primary whose head is an
earlier entry of the mirror's chain (restored from an older backup, then
frozen) holds nothing the mirror lacks and is promoted over. The promotion
counts the audit rows the frozen primary wrote since the last sync (the
reads and leases it served) from the primary's own record when it synced
back from the mirror, else from the mirror's record when the frozen head is
the mirror's, and says they cannot be counted from here otherwise;
either way they can never be brought over afterwards — keep them with
`maruhi project export --server <old primary>`. `--force` promotes past
every guard but still says what it overrides. A stale old primary can never
be synced over the promoted one; `maruhi mirror mark` refuses to mark a
project whose chain and the source's are not one chain (neither head an
entry of the other — such a mirror could never be synced), refuses a
source that is itself a mirror of a third deployment (mark against that
one — the star), and refuses to freeze a project ahead of a source that
holds it writable (no sync brings entries into a writable deployment: mark
the other way round), all unless `--force`, which marks anyway and says what it overrides;
marking a primary that is ahead of a mirror frozen for it (the freeze) is
accepted with a note naming the last sync to run, and marking a copy equal
to or behind one frozen for it with a note naming the promotion to run
(neither copy accepts writes until one is promoted). The mark starts the
project's audit position at 0: the first sync accepts the new source's log
whatever its length, and keeps every row of this project's own log the
replica does not carry, re-appended after it. A deployment is named by its
origin string — the one the freeze used: promote under that name. Its
server key fingerprint only refuses (`maruhi mirror mark` refuses a source
that publishes this server's key: the server itself under another hostname,
or another deployment sharing one `SERVER_ENC_KEY_SEED`) or names a way out;
it never lifts a guard, since it is self-reported. After the promotion the
command lists the other server keys the chain grants, each with the
environments its grant covers: if that deployment was **compromised**
rather than lost, revoke the key it names (`maruhi server revoke
<fingerprint>`) and rotate those environments (`maruhi env rotate`) — the
wraps it holds are retired by the rotation, not by the promotion. It also
says when this deployment's own key is not granted yet (CI leases need it).

What a mirror does not do: it does not forward writes, it is as fresh as its
last sync, and the identities of members added after the bootstrap are not
carried (re-run the identities step of the import for them).

## Rate limits on unauthenticated endpoints (bindings required, WAF rules optional)

Of maruhi's unauthenticated surface, the paths in the WAF table below are the
ones where a third party can trigger work that costs money or drain a shared
quota (the other unauthenticated surfaces stay lightweight: `/auth/github/start`
without a `signup_code` is a self-contained response with no database access;
`/auth/config` performs one indexed D1 point read for the `signupPolicy`
advisory). All of them already have server-side defenses (input
size caps, stateless MAC verification before any lookup, a fixed window per
project, and a TTL cache for JWKS).

**The deploy config ships per-source-IP Workers Rate Limiting bindings** for
every path in the WAF table below, at the limits that table recommends, so a
default deploy enforces them by itself (Cloudflare's docs list no plan
requirement for the binding at the time of writing). The bindings are required:
a path whose binding is missing from the deployment answers 503
`SetupIncomplete` (`rate-limit-unconfigured`) instead of running without its
limit (AUTH_SPEC §4-1). A limiter that fails at run time lets the request
through and leaves a `rate limiter call failed` warning in the Worker's logs.
These bindings are per-colo and memory-backed (best effort): a distributed
flood spread across colos can still exceed the nominal number, so the optional
WAF rules below remain the stronger, globally-counted option.

| Binding | Path it guards |
|---|---|
| `CLI_START_RATE_LIMIT` | `POST /auth/cli/start` |
| `CLI_VERIFY_RATE_LIMIT` | `GET /auth/cli/verify` |
| `CLI_APPROVE_RATE_LIMIT` | `POST /auth/cli/approve` |
| `CLI_POLL_RATE_LIMIT` | `POST /auth/cli/poll` |
| `OAUTH_CALLBACK_RATE_LIMIT` | `GET /auth/github/callback` |
| `SIGNUP_START_RATE_LIMIT` | `GET /auth/github/start` with a `signup_code` |
| `LEASE_RATE_LIMIT` | the lease, `.../rotation-proposals` and `.../rotation-proposals/preflight` |

`/auth/github/callback` gained its binding later than the others (it was
initially left to the WAF alone as a browser navigation path). It is not
redundant: each callback can trigger a GitHub code exchange against the
per-OAuth-App quota, and its `state` check is a cookie-vs-query comparison with
no server-side state, so a non-browser caller supplies both halves itself and
always passes it.

If legitimate traffic arrives through shared egress IPs — a large CI matrix on
shared runners funneling many lease calls through one address, or a whole team
logging in behind one office NAT — the per-IP defaults can throttle it (429).
The per-colo counting already makes the effective ceiling looser than the
nominal number, but if you still hit it, raise the `limit` values in
`cloudflare.config.ts` to match your traffic shape. Do not remove a binding
entry: the path it guards then answers 503 `SetupIncomplete`.

Optionally, add the following in the dashboard under Security → WAF → Rate
limiting rules.
**The Free plan allows only one rule, so in that case pick
`/auth/github/callback`** (it is the surface in the table where exhausting the
per-OAuth-App code-exchange quota stops login for the **entire deployment**, not
merely degrades one caller):

| Path | Recommended limit | Why |
|---|---|---|
| `/auth/cli/start` | 10 requests / min / IP | Unauthenticated and recordless (nothing is stored — AUTH_SPEC §4-1), so the cost is pure CPU: each request computes two HMACs. A per-IP cap keeps a flood from turning that into a Workers bill |
| `/auth/cli/verify` | 30 requests / min / IP | The CLI flow's browser-leg entry (AUTH_SPEC §4-3). The flow-signing key is resolved (get-or-create against D1) before vsig verification, so an unauthenticated flood reaches database writes despite the stateless design. A legitimate login arrives here only a few times (including the signup-guidance resume), so the cap matches the callback it leads into |
| `/auth/cli/approve` | 30 requests / min / IP | The approval form POST (AUTH_SPEC §4-3). The single-use ticket is the only credential, so every well-formed unauthenticated POST runs the decision CAS against D1; the cap bounds that write amplification. A legitimate approver submits once per page opening (reopening the page replaces the ticket instead of re-posting) |
| `/auth/cli/poll` | 30 requests / min / IP | Unauthenticated; the legitimate CLI polls at a 5-second floor (12/min), so 30/min leaves room for several concurrent flows behind one address. Fabricated credentials are rejected by a stateless MAC check before any database lookup, and the limit is enforced before even that |
| `/auth/github/callback` | 30 requests / min / IP | Each request can trigger one GitHub code exchange (the legitimate flow is at most 3 calls including `/user` and `/user/emails` after success), and the server cannot validate the code contents so format checks cannot block it. **This is the browser login path — both web login and the CLI flow's browser leg — so loosen it relative to start to allow shared egress such as office NAT** |
| `/auth/github/start` (requests carrying `signup_code`) | 10 requests / min / IP | Each code-bearing start performs one D1 read to pre-validate the signup invite code (AUTH_SPEC §3). The code is a 256-bit single-use value, so this is not a guessing oracle; the cap protects the database. A plain start (no `signup_code`) is the login funnel and stays unlimited |
| `/projects/*/environments/*/lease`, `/projects/*/environments/*/rotation-proposals` and `.../rotation-proposals/preflight` | 60 requests / min / IP, shared | The workload paths (AUTH_SPEC §14) share one budget. The server-side windows (300 leases / hour, 60 proposal mints / hour) are per project and do not care who is calling. A modest per-IP cap that does not interfere with normal CI retries absorbs a single source running wild or being abusive (the external call here — fetching the issuer's JWKS — is already TTL-cached with a cooldown, and does not happen on every request) |

CLI / CI paths (cli/start, cli/poll and the workload paths) have spread-out source IPs and
easy retries, so per-IP limits almost never get in the way of normal operation.
callback is the exception: concurrent logins behind shared egress can bunch up,
so do not go below the recommended value above.

## Updates (version upgrades)

```sh
git pull
bun install
cd apps/server
bun run deploy   # apply migrations → deploy (always this order, automatic)
```

Commit the local edit to `cloudflare.config.ts` from step 2 (the database ID)
to your own fork (if upstream changes this file, `git pull` will collide with
an uncommitted edit. If you do not commit it, re-apply the edit after pull).
client_id / client_secret live in Workers Secrets, so updates do not touch them.

**Config-carrying updates**: some changes ship as `cloudflare.config.ts`
changes (bindings such as the per-IP rate limits), not just code. They take
effect only after you redeploy with the updated config, so pull the config
too, not just the code (code that needs a binding your config lacks answers
503 `SetupIncomplete` on the path it guards).

Update the server before the CLIs: a CLI assumes a server of the same release
or newer.

## Troubleshooting

- **`/auth/config` / `/auth/github/start` / `/auth/cli/start` return 503
  `SetupIncomplete` (`github-oauth-unconfigured`)**: either `GITHUB_CLIENT_ID` or
  `GITHUB_CLIENT_SECRET` is unregistered (a missed secret registration — step 5).
  List registered secrets with
  `bunx cf workers secrets list --worker maruhi-server` (values are not shown)
- **A rate-limited path (login, the OAuth callback, a lease) returns 503
  `SetupIncomplete` (`rate-limit-unconfigured`)**: the deployment lacks that
  path's rate-limit binding ("Rate limits on unauthenticated endpoints" lists them). Restore the
  binding entries in `cloudflare.config.ts` and redeploy
- **CLI login's verification link shows "This sign-in link can't be used"**:
  the link expired (flows last 15 minutes), was already used, or was edited in
  transit. Run `maruhi login` again for a fresh link
- **Browser login lands on a GitHub error page**: callback URL mismatch.
  Confirm the OAuth App Authorization callback URL is exactly
  `<deploy-url>/auth/github/callback` (full match on http/https, trailing slash,
  and subdomain)
- **`bun run deploy` migration apply returns `couldn't find DB`**:
  `database_id` was not filled in (step 2)
- **`maruhi project init` says the organization already holds the maximum
  number of projects (429 `ProjectLimit`)**: the per-organization project
  limit (default 100 — "Tenant quotas"). Existing projects are unaffected;
  raise `MAX_ACTIVE_PROJECTS_PER_ORG` in `apps/server/src/policy.ts` and
  redeploy if the deployment legitimately needs more
- **A push fails with `DataLimitExceeded` and
  `resource: "environment-ciphertext-bytes"`**: the environment's current
  values would exceed 8 MiB of ciphertext ("Tenant quotas"). Delete values
  the environment no longer needs or move some to another environment;
  replacing a value with one of the same size or smaller is never refused by
  this limit (the 9 GB storage guard and the 1 GiB cumulative cap still apply)
- **Every chain change fails with `ChainCapacityExceeded` (422)**: the
  project's chain holds 10,000 entries or 12 MiB of canonical bytes ("Tenant
  quotas"). Entries are never removed, so the project stays readable but
  takes no further member, device, environment or rotation change. Raise
  `MAX_CHAIN_TOTAL_CANONICAL_BYTES` (mind the frame and memory costs in
  "Tenant quotas") or
  `MAX_CHAIN_ENTRIES` in `apps/server/src/policy.ts` and redeploy
- **Pushes / creates fail with `DataLimitExceeded` and
  `resource: "project-storage-bytes"` while pulls still work**: the project's
  Durable Object storage crossed the 9 GB guard ("Tenant quotas"). This is
  working as intended. Everything but the audit log is capped far lower
  (ciphertext at 1 GiB, AUTH_SPEC §12-8), so at 9 GB the project is almost
  always mostly audit rows, which are never pruned: deleting environments,
  variables or DEK wraps (accepted above the threshold) frees little.
  Plan the move before the 10 GB floor, where pulls stop too: the owner can
  keep the history with `maruhi project export`, and the members create a
  new project and push the values into it (their CLIs still decrypt them in
  the band). An import of the export elsewhere carries the same audit log, so
  it does not reset the size
- **`/auth/config` has no `serverKeyFingerprintHex` /
  `maruhi server grant` says "The server has no deployment keypair configured"**:
  `SERVER_ENC_KEY_SEED` is unregistered, or the value is not 64 hex characters
  (a malformed value is treated as unset — this is not a 503), or the X-Wing
  known-answer self-test failed at key load (the worker log says
  `the X-Wing known-answer self-test failed`; check that the
  `webcrypto_modern_algorithms` compatibility flag is still set).
  Pipe the output of `openssl rand -hex 32 | tr -d '\n'` into `bunx cf
  workers secrets update SERVER_ENC_KEY_SEED --type secret_text --worker
  maruhi-server` (the server does not trim the value, so a trailing newline
  or quote makes it malformed)

## Notes

- **Rotating client_secret**: issue a new secret on the GitHub side →
  `bunx cf workers secrets update GITHUB_CLIENT_SECRET --type secret_text --worker maruhi-server`
  (takes effect immediately; no redeploy) → delete the old secret on the
  GitHub side
- **Custom domain**: you may add `domains` to `cloudflare.config.ts` (the
  hosted mode uses it for `my.maruhi.app`). The OAuth callback is derived
  from the request origin, so **update the GitHub OAuth App callback URL to
  the same domain**
- **Deploy to Cloudflare button**: planned for the README after the repository
  goes public (Phase 2). Prerequisite work for the button (folding migrations
  into deploy, resolving the database ID from the deploy config, and putting
  client_id in a secret so post-deploy setup is just two secret updates) is
  done — with one re-verification item: whether the button understands
  `cloudflare.config.ts` (it predates cf and was designed around wrangler
  configs).
  Four points remain unverified and can only be verified against a public
  repository, so they will be checked at public release:
  (1) whether the button's monorepo support detects
  `apps/server/cloudflare.config.ts` from the repository-root URL and
  auto-provisions D1. (2) whether the button's build pipeline runs the
  `apps/server` `deploy` script (including migrations) — if it falls back to
  a plain `cf deploy`, the app is published with migrations unapplied and
  every endpoint that touches the DB returns 500.
  The setup page will likely need the deploy command overridden. (3) whether
  the button's provisioning replaces the committed placeholder
  database ID (`00000000-0000-4000-8000-…`) with the real ID —
  Cloudflare's docs recommend documenting a default and "update the config
  with the ID of the newly created resource", so if the button does not
  replace it the deploy fails with an API error against a UUID that does not
  exist (in that case the placeholder has to be removed). (4) how the
  button's provisioning interacts with `--no-provision`: the `apps/server`
  `deploy` script runs `cf deploy --no-provision`, which turns off cf's own
  auto-provisioning, so the D1 database must already exist before that
  script runs. If the button relies on cf's deploy-time provisioning rather
  than creating resources in its own step first, the button needs its own
  deploy command (one that keeps provisioning on for the first deploy)
- For the API spec including non-auth endpoints see `docs/AUTH_SPEC.md`; for the
  crypto spec see `docs/CRYPTO_SPEC.md`
