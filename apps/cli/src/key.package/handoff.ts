import { cryptoEffect, cryptoPromise, fromCryptoResult, type UserId } from "@maruhi/core";
import {
  computeHandoffRequestId,
  decodeHex,
  encodeHandoffCode,
  encodeHex,
  type EncryptionKeyPair,
  exportEncryptionPublicKey,
  generateEncryptionKeyPair,
  type GuardianMode,
  joinGuardianShares,
  openHandoffValue,
  unwrapMasterBlob,
} from "@maruhi/crypto";
import { Clock, Duration, Effect, Schedule, Stdio } from "effect";
import type { HttpClient } from "effect/http";

import { ensureSensitiveTerminalAllowed } from "../agent-gate.ts";
import type { MaruhiClient } from "../api.ts";
import { displayText } from "../display.ts";
import { cliError, type CliError } from "../errors.ts";
import { toCliError } from "../failure.ts";
import { CliIo, type CliIoShape } from "../io.ts";
import { parseStoredMasterKey, type StoredMasterKey } from "../keychain.ts";
import { decodeWrapped } from "../master-ops.ts";
import type { CliSession } from "../session.ts";

const POLL_INTERVAL = Duration.seconds(3);

function ensureHandoffRequestAllowed(io: CliIoShape): Effect.Effect<void, CliError, Stdio.Stdio> {
  return ensureSensitiveTerminalAllowed({
    agent: io.agentProfile(),
    stderrIsTerminal: io.stderrIsTerminal(),
    agentError:
      "Refused to request a key handoff because an AI agent environment was detected (the restored reserve key would land in the agent's session; run this yourself on a human interactive terminal)",
    terminalError:
      "Key handoff requests are only allowed on an interactive terminal (stdin, stdout, and stderr must all be terminals; pipes, redirects, CI, and AI agents are refused)",
  });
}

interface ApprovalWire {
  readonly source: string;
  readonly shareIndex: number;
  readonly approverUserId: UserId;
  readonly approverKeyFingerprintHex: string;
  readonly encHex: string;
  readonly ciphertextHex: string;
}

interface GroupSummary {
  readonly groupId: string;
  readonly mode: GuardianMode;
  readonly guardianCount: number;
}

interface Assembled {
  readonly group: GroupSummary;
  readonly approvals: readonly ApprovalWire[];
}

function assemble(
  approvals: readonly ApprovalWire[],
  groups: readonly GroupSummary[],
): Assembled | null {
  for (const group of groups) {
    const shares = approvals.filter((a) => a.source === group.groupId);
    if (group.mode === "any" && shares.length >= 1) {
      return { group, approvals: shares.slice(0, 1) };
    }
    if (group.mode === "all") {
      const indexes = new Set(shares.map((s) => s.shareIndex));
      const complete =
        indexes.size === group.guardianCount &&
        Array.from({ length: group.guardianCount }, (_, i) => i + 1).every((i) => indexes.has(i));
      if (complete) {
        return { group, approvals: shares };
      }
    }
  }
  return null;
}

function decodeBlobWrap(blob: {
  readonly nonceHex: string;
  readonly ciphertextHex: string;
}): Effect.Effect<{ readonly nonce: Uint8Array; readonly ciphertext: Uint8Array }, CliError> {
  const nonce = decodeHex(blob.nonceHex);
  const ciphertext = decodeHex(blob.ciphertextHex);
  return nonce === null || ciphertext === null
    ? Effect.fail(cliError("The server response is malformed (cannot decode hex)"))
    : Effect.succeed({ nonce, ciphertext });
}

const openApproval = Effect.fn("handoff.openApproval")(function* (input: {
  readonly ephemeral: EncryptionKeyPair;
  readonly userId: UserId;
  readonly requestId: string;
  readonly approval: ApprovalWire;
}): Effect.fn.Return<Uint8Array, CliError> {
  const wrapped = yield* decodeWrapped(input.approval);
  return yield* cryptoEffect(() =>
    openHandoffValue({
      ephemeralKeyPair: input.ephemeral,
      wrapped,
      context: {
        userId: input.userId,
        requestId: input.requestId,
        source: input.approval.source,
        shareIndex: input.approval.shareIndex,
        approverUserId: input.approval.approverUserId,
      },
    }),
  ).pipe(
    Effect.mapError(() =>
      cliError(
        `Cannot open the approval from ${displayText(input.approval.approverUserId)}: it was not sealed to this request's key, or its context was altered in transit. The handoff was aborted — re-run and hand the new code to the guardians again`,
      ),
    ),
  );
});

const recoverBlob = Effect.fn("handoff.recoverBlob")(function* (input: {
  readonly client: MaruhiClient;
  readonly ephemeral: EncryptionKeyPair;
  readonly userId: UserId;
  readonly requestId: string;
  readonly assembled: Assembled;
}): Effect.fn.Return<Uint8Array, CliError, HttpClient.HttpClient> {
  const values: Uint8Array[] = [];
  for (const approval of input.assembled.approvals) {
    values.push(yield* openApproval({ ...input, approval }));
  }
  const kek = yield* fromCryptoResult(
    joinGuardianShares({
      mode: input.assembled.group.mode,
      shares: values,
      expectedCount: input.assembled.group.guardianCount,
    }),
  ).pipe(Effect.mapError(() => cliError("Failed to reassemble the group key from the shares")));
  const group = yield* input.client.keyWraps
    .guardianGet({ params: { groupId: input.assembled.group.groupId } })
    .pipe(Effect.mapError(toCliError));
  const wrapped = yield* decodeBlobWrap(group.wrap);
  return yield* cryptoEffect(() =>
    unwrapMasterBlob({
      kek,
      wrapped,
      context: {
        userId: input.userId,
        kind: "guardian",
        wrapRef: group.groupId,
        mode: group.mode,
      },
    }),
  ).pipe(
    Effect.mapError(() =>
      cliError(
        "Cannot decrypt the wrapped reserve key with the approvals received. The wrap and the approvals do not match (the ledger or the approvals were altered) — the handoff was aborted",
      ),
    ),
  );
});

interface HandoffRequest {
  readonly ephemeral: EncryptionKeyPair;
  readonly ephemeralPubHex: string;
  readonly code: string;
  readonly requestId: string;
}

const newHandoffRequest = Effect.fn("handoff.newHandoffRequest")(function* (): Effect.fn.Return<
  HandoffRequest,
  CliError
> {
  const ephemeral = yield* cryptoPromise("generateEncryptionKeyPair", () =>
    generateEncryptionKeyPair(),
  ).pipe(Effect.mapError(() => cliError("Failed to generate the handoff key (crypto error)")));
  const publicKey = yield* cryptoPromise("exportEncryptionPublicKey", () =>
    exportEncryptionPublicKey(ephemeral.publicKey),
  ).pipe(Effect.mapError(() => cliError("Failed to export the handoff key (crypto error)")));
  const requestId = yield* cryptoEffect(() => computeHandoffRequestId(publicKey)).pipe(
    Effect.mapError(() => cliError("Failed to derive the handoff code")),
  );
  const code = yield* cryptoEffect(() => encodeHandoffCode(requestId)).pipe(
    Effect.mapError(() => cliError("Failed to derive the handoff code")),
  );
  return { ephemeral, ephemeralPubHex: encodeHex(publicKey), code, requestId };
});

const announceCode = Effect.fn("handoff.announceCode")(function* (
  io: CliIoShape,
  code: string,
  groups: readonly GroupSummary[],
): Effect.fn.Return<void> {
  yield* io.logError("");
  yield* io.logError("Handoff code (a digest of a public key, not a secret):");
  yield* io.logError("");
  yield* io.logError(`    ${code}`);
  yield* io.logError("");
  yield* io.logError(
    "Send this code to a guardian and ask them to run `maruhi guardian approve` with it (confirm with them out of band that it is you)",
  );
  yield* io.logError(
    `Registered guardian groups: ${groups.map((g) => `${g.groupId} (${g.mode}, ${g.guardianCount} guardians)`).join(", ")}`,
  );
  yield* io.logError(
    "Waiting for approvals (the request expires after 15 minutes; press Ctrl+C to cancel)",
  );
});

const awaitApprovals = Effect.fn("handoff.awaitApprovals")(function* (input: {
  readonly client: MaruhiClient;
  readonly requestId: string;
  readonly groups: readonly GroupSummary[];
  readonly expiresAtMs: number;
}): Effect.fn.Return<Assembled, CliError, HttpClient.HttpClient> {
  let received = 0;
  const outcome = yield* Effect.repeat(
    Effect.gen(function* () {
      if ((yield* Clock.currentTimeMillis) >= input.expiresAtMs) {
        return { kind: "expired" as const };
      }
      const page = yield* input.client.keyWraps
        .handoffApprovals({ params: { requestId: input.requestId } })
        .pipe(Effect.mapError(toCliError));
      received = page.approvals.length;
      const assembled = assemble(page.approvals, input.groups);
      return assembled === null
        ? { kind: "waiting" as const }
        : { kind: "assembled" as const, assembled };
    }),
    {
      schedule: Schedule.spaced(POLL_INTERVAL),
      until: (round) => round.kind !== "waiting",
    },
  );
  return outcome.kind === "assembled"
    ? outcome.assembled
    : yield* Effect.fail(
        cliError(
          `The handoff request expired without enough approvals (${received} received). Re-run to issue a new code`,
        ),
      );
});

export const requestHandoffReserve = Effect.fn("handoff.requestHandoffReserve")(function* (input: {
  readonly session: CliSession;
  readonly client: MaruhiClient;
}): Effect.fn.Return<StoredMasterKey, CliError, CliIo | Stdio.Stdio | HttpClient.HttpClient> {
  const io = yield* CliIo;
  yield* ensureHandoffRequestAllowed(io);
  const status = yield* input.client.keyWraps.status({}).pipe(Effect.mapError(toCliError));
  const groups: GroupSummary[] = status.guardianGroups.map((g) => ({
    groupId: g.groupId,
    mode: g.mode,
    guardianCount: new Set(g.guardians.map((row) => row.shareIndex)).size,
  }));
  if (groups.length === 0) {
    return yield* Effect.fail(
      cliError(
        "You have no guardians registered, so nobody can approve a handoff. Open the reserve key with your recovery code (`maruhi key recover`) or a passkey (`--passkey`) instead",
      ),
    );
  }
  const request = yield* newHandoffRequest();
  const created = yield* input.client.keyWraps
    .handoffCreate({
      payload: { requestId: request.requestId, ephemeralPubHex: request.ephemeralPubHex },
    })
    .pipe(
      Effect.catchTag("KeyWrapRateLimited", (error) =>
        Effect.fail(
          cliError(
            `The handoff request limit was reached. Retry after ${error.retryAfterSeconds} seconds`,
          ),
        ),
      ),
      Effect.mapError(toCliError),
    );
  yield* announceCode(io, request.code, groups);
  const assembled = yield* awaitApprovals({
    client: input.client,
    requestId: request.requestId,
    groups,
    expiresAtMs: created.expiresAtMs,
  });
  const blob = yield* recoverBlob({
    client: input.client,
    ephemeral: request.ephemeral,
    userId: input.session.userId,
    requestId: request.requestId,
    assembled,
  });
  const record = parseStoredMasterKey(new TextDecoder().decode(blob));
  if (record === null) {
    return yield* Effect.fail(
      cliError(
        "The decrypted blob is not a key record. The ledger holds a broken record, or a newer maruhi wrote it — update maruhi, or open the reserve key another way",
      ),
    );
  }
  for (const approval of assembled.approvals) {
    yield* io.log(
      `approved by ${displayText(approval.approverUserId)} (guardian, group ${displayText(approval.source)}; device key fingerprint ${approval.approverKeyFingerprintHex})`,
    );
  }
  yield* input.client.keyWraps
    .handoffCancel({ params: { requestId: request.requestId } })
    .pipe(Effect.ignore);
  return record;
});
