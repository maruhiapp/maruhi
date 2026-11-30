import {
  cryptoEffect,
  fromCryptoResult,
  type KeyFingerprintHex,
  type UserId,
  type ProjectId,
} from "@maruhi/core";
import {
  type ChainDevice,
  type ChainMember,
  decodeHandoffCode,
  decodeHex,
  encodeHex,
  type EncryptionKey,
  generateMasterWrapKek,
  type GuardianMode,
  importEncryptionPublicKey,
  sealGuardianShare,
  splitGuardianKek,
  wrapMasterBlob,
  verifyHandoffEphemeralKey,
} from "@maruhi/crypto";
import { Effect, Stdio } from "effect";
import type { HttpClient } from "effect/http";

import { ensureSensitiveTerminalAllowed } from "../agent-gate.ts";
import type { MaruhiClient } from "../api.ts";
import type { CliServices } from "../cli.ts";
import { type CommonFlags, openMetadataProject, openSession } from "../context.ts";
import { devicesOf } from "../device-key.ts";
import { countNoun, displayText } from "../display.ts";
import { cliError, type CliError, evidenceError, usageError } from "../errors.ts";
import { toCliError } from "../failure.ts";
import { confirmByLastWord, fingerprintWords, formatWordList } from "../fp-words.ts";
import { CliIo, type CliIoShape } from "../io.ts";
import type { Keychain } from "../keychain.ts";
import { serializeStoredMasterKey } from "../keychain.ts";
import {
  confirmKnownFingerprint,
  consultFingerprintBook,
  FingerprintBook,
  usableBookHit,
} from "../known-fingerprints.ts";
import {
  decodeWrapped,
  newLedgerId,
  openOwnGuardianShare,
  sealForRequester,
} from "../master-ops.ts";
import { logNote, logWarning } from "../notice.ts";
import type { ReserveKeys } from "../reserve.package/index.ts";
import { type CliSession, loadMasterKeys, type MasterKeys } from "../session.ts";

const MAX_GUARDIANS = 5;

function ensureGuardianCeremonyAllowed(io: CliIoShape): Effect.Effect<void, CliError, Stdio.Stdio> {
  return ensureSensitiveTerminalAllowed({
    agent: io.agentProfile(),
    stderrIsTerminal: io.stderrIsTerminal(),
    agentError:
      "Refused to run the guardian key confirmation ceremony: an AI agent environment was detected. Run `maruhi guardian add` yourself in a terminal",
    terminalError:
      "Designating guardians is only allowed on an interactive terminal (stdin, stdout, and stderr must all be terminals; pipes, redirects, CI, and AI agents are refused)",
  });
}

const confirmGuardianFingerprint = Effect.fn("guardian.confirmGuardianFingerprint")(
  function* (input: {
    readonly origin: string;
    readonly userId: UserId;
    readonly fingerprintHex: string;
  }): Effect.fn.Return<void, CliError, CliIo | FingerprintBook | Stdio.Stdio> {
    const io = yield* CliIo;
    const words = yield* fingerprintWords(
      input.fingerprintHex,
      "The guardian's key fingerprint is malformed",
    );
    const book = yield* consultFingerprintBook({
      origin: input.origin,
      userId: input.userId,
      fingerprintHex: input.fingerprintHex,
    });
    const hit = yield* usableBookHit({ book, flagProvided: false, isAgent: false });
    yield* io.log(`Guardian ${displayText(input.userId)} — device key fingerprint:`);
    yield* io.log(`  hex:  ${input.fingerprintHex}`);
    yield* io.log(`  word: ${formatWordList(words)}`);
    if (hit === null) {
      yield* io.log(
        "Check that this word list matches the 12 words this person reads to you out of band (e.g. over a call — `maruhi key show` on that device prints them). This device will be able to help restore your reserve key",
      );
    }
    yield* book.warnIfChanged;
    if (hit !== null) {
      yield* confirmKnownFingerprint({
        entry: hit,
        filePath: book.filePath,
        prompt: `Type yes to seal a share to this previously verified device of ${displayText(input.userId)}`,
        cancelText: "guardian add was cancelled.",
      });
      return;
    }
    yield* confirmByLastWord({
      words,
      promptText:
        "Once you have checked against this person's out-of-band read-out (e.g. a call), type the last of the 12 words shown above",
      mismatchText: "That does not match. Type the last word of the list shown above",
      exhaustedText:
        "Guardian key fingerprint confirmation failed (the re-typed word does not match). No guardian group was created — re-run once you can check with this person",
    });
    yield* book.record;
  },
);

function guardianInputRejection(input: {
  readonly selfUserId: UserId;
  readonly mode: GuardianMode;
  readonly userIds: readonly string[];
}): string | null {
  if (input.userIds.length > MAX_GUARDIANS) {
    return `At most ${MAX_GUARDIANS} guardians per group`;
  }
  if (input.mode === "all" && input.userIds.length < 2) {
    return "Mode all needs at least 2 guardians (use mode any for a single guardian)";
  }
  if (new Set(input.userIds).size !== input.userIds.length) {
    return "The same user was given more than once";
  }
  if (input.userIds.includes(input.selfUserId)) {
    return "You cannot be your own guardian";
  }
  return null;
}

interface GuardianMember {
  readonly userId: UserId;
  readonly devices: readonly ChainDevice[];
}

interface SealedShare {
  readonly shareIndex: number;
  readonly guardianUserId: UserId;
  readonly guardianEncPubHex: string;
  readonly guardianKeyFingerprintHex: KeyFingerprintHex;
  readonly encHex: string;
  readonly ciphertextHex: string;
}

function resolveGuardians(input: {
  readonly projectId: ProjectId;
  readonly members: ReadonlyMap<string, ChainMember>;
  readonly userIds: readonly string[];
}): Effect.Effect<readonly GuardianMember[], CliError> {
  return Effect.forEach(input.userIds, (userId) => {
    const member = input.members.get(userId);
    if (member === undefined) {
      return Effect.fail(
        cliError(
          `${displayText(userId)} is not a current member of project ${displayText(input.projectId)}. Guardians must be members of a project you share (their keys come from that project's verified chain)`,
        ),
      );
    }
    return Effect.succeed({ userId: member.userId, devices: devicesOf(member) });
  });
}

const sealShareFor = Effect.fn("guardian.sealShareFor")(function* (input: {
  readonly wardUserId: UserId;
  readonly groupId: string;
  readonly mode: GuardianMode;
  readonly shareIndex: number;
  readonly guardianUserId: UserId;
  readonly device: ChainDevice;
  readonly share: Uint8Array;
}): Effect.fn.Return<SealedShare, CliError> {
  const encPub = decodeHex(input.device.encPubHex);
  const publicKey =
    encPub === null
      ? null
      : yield* cryptoEffect(() => importEncryptionPublicKey(encPub)).pipe(
          Effect.mapError(() =>
            cliError(`The chain key of ${displayText(input.guardianUserId)} cannot be imported`),
          ),
        );
  if (publicKey === null) {
    return yield* Effect.fail(
      cliError(`The chain key of ${displayText(input.guardianUserId)} cannot be imported`),
    );
  }
  const sealed = yield* cryptoEffect(() =>
    sealGuardianShare({
      guardianPublicKey: publicKey,
      share: input.share,
      context: {
        userId: input.wardUserId,
        groupId: input.groupId,
        mode: input.mode,
        shareIndex: input.shareIndex,
        guardianUserId: input.guardianUserId,
      },
    }),
  ).pipe(Effect.mapError(() => cliError("Failed to seal a guardian share")));
  return {
    shareIndex: input.shareIndex,
    guardianUserId: input.guardianUserId,
    guardianEncPubHex: input.device.encPubHex,
    guardianKeyFingerprintHex: input.device.keyFingerprintHex,
    encHex: encodeHex(sealed.enc),
    ciphertextHex: encodeHex(sealed.ciphertext),
  };
});

const prepareGroup = Effect.fn("guardian.prepareGroup")(function* (input: {
  readonly wardUserId: UserId;
  readonly reserve: ReserveKeys;
  readonly groupId: string;
  readonly mode: GuardianMode;
  readonly guardians: readonly GuardianMember[];
}): Effect.fn.Return<
  {
    readonly wrap: { readonly nonceHex: string; readonly ciphertextHex: string };
    readonly shares: readonly SealedShare[];
  },
  CliError
> {
  const kek = generateMasterWrapKek();
  const blob = new TextEncoder().encode(serializeStoredMasterKey(input.reserve.record));
  const wrapped = yield* cryptoEffect(() =>
    wrapMasterBlob({
      kek,
      masterSecretBlob: blob,
      context: {
        userId: input.wardUserId,
        kind: "guardian",
        wrapRef: input.groupId,
        mode: input.mode,
      },
    }),
  ).pipe(Effect.mapError(() => cliError("Failed to prepare the guardian group")));
  const split = yield* fromCryptoResult(
    splitGuardianKek({ kek, mode: input.mode, count: input.guardians.length }),
  ).pipe(Effect.mapError(() => cliError("Failed to prepare the guardian group")));
  if (split.length !== input.guardians.length) {
    return yield* Effect.fail(cliError("Failed to prepare the guardian group"));
  }
  const shares: SealedShare[] = [];
  for (const [index, guardian] of input.guardians.entries()) {
    for (const device of guardian.devices) {
      shares.push(
        yield* sealShareFor({
          wardUserId: input.wardUserId,
          groupId: input.groupId,
          mode: input.mode,
          shareIndex: index + 1,
          guardianUserId: guardian.userId,
          device,
          share: split[index] ?? new Uint8Array(),
        }),
      );
    }
  }
  return {
    wrap: {
      nonceHex: encodeHex(wrapped.nonce),
      ciphertextHex: encodeHex(wrapped.ciphertext),
    },
    shares,
  };
});

export const guardianAddOp = Effect.fn("guardian.guardianAddOp")(function* (input: {
  readonly flags: CommonFlags;
  readonly mode: GuardianMode;
  readonly userIds: readonly string[];
  readonly openReserve: (
    session: CliSession,
    client: MaruhiClient,
  ) => Effect.Effect<ReserveKeys, CliError, CliServices>;
}): Effect.fn.Return<void, CliError, CliServices> {
  const io = yield* CliIo;
  yield* ensureGuardianCeremonyAllowed(io);
  const context = yield* openMetadataProject(input.flags);
  const rejection = guardianInputRejection({
    selfUserId: context.session.userId,
    mode: input.mode,
    userIds: input.userIds,
  });
  if (rejection !== null) {
    return yield* Effect.fail(usageError(rejection));
  }
  const guardians = yield* resolveGuardians({
    projectId: context.projectId,
    members: context.verified.state.members,
    userIds: input.userIds,
  });
  for (const guardian of guardians) {
    for (const device of guardian.devices) {
      yield* confirmGuardianFingerprint({
        origin: context.origin,
        userId: guardian.userId,
        fingerprintHex: device.keyFingerprintHex,
      });
    }
  }
  const reserve = yield* input.openReserve(context.session, context.client);
  const groupId = yield* newLedgerId();
  const prepared = yield* prepareGroup({
    wardUserId: context.session.userId,
    reserve,
    groupId,
    mode: input.mode,
    guardians,
  });
  yield* context.client.keyWraps
    .guardianCreate({
      payload: {
        groupId,
        mode: input.mode,
        wrap: { suite: "maruhi/v2", ...prepared.wrap },
        shares: prepared.shares,
      },
    })
    .pipe(
      Effect.catchTag("KeyWrapPolicy", (error) =>
        Effect.fail(cliError(`The server rejected the guardian group (${error.reason})`)),
      ),
      Effect.mapError(toCliError),
    );
  yield* io.log(
    `Registered guardian group ${groupId} (mode ${input.mode}: ${input.mode === "any" ? "any one guardian can approve" : "all guardians must approve"})`,
  );
  for (const [index, guardian] of guardians.entries()) {
    yield* io.log(
      `  ${index + 1}. ${displayText(guardian.userId)} (${guardian.devices.length === 1 ? "1 device" : `${guardian.devices.length} devices`}: ${guardian.devices.map((device) => device.keyFingerprintHex).join(", ")})`,
    );
  }
  yield* logNote(
    "shares are sealed to the guardians' current devices; a guardian who adds a device later or revokes one cannot open the share on it. Check with `maruhi guardian list --project <id>` and re-add the group if needed. To restore on a machine with no device key, run `maruhi key recover --handoff` there and send the code to a guardian",
  );
});

interface GuardianRow {
  readonly shareIndex: number;
  readonly guardianUserId: UserId;
  readonly guardianKeyFingerprintHex: string;
}

type Staleness = "left" | "device-gone" | null;

function stalenessOf(
  guardian: GuardianRow,
  chainMembers: ReadonlyMap<string, ChainMember> | null,
): Staleness {
  if (chainMembers === null) {
    return null;
  }
  const current = chainMembers.get(guardian.guardianUserId);
  if (current === undefined) {
    return "left";
  }
  return current.devices.has(guardian.guardianKeyFingerprintHex) ? null : "device-gone";
}

const reportGroup = Effect.fn("guardian.reportGroup")(function* (
  group: {
    readonly groupId: string;
    readonly mode: GuardianMode;
    readonly guardians: readonly GuardianRow[];
  },
  chainMembers: ReadonlyMap<string, ChainMember> | null,
): Effect.fn.Return<void, never, CliIo> {
  const io = yield* CliIo;
  const shareIndexes = [...new Set(group.guardians.map((row) => row.shareIndex))].toSorted(
    (a, b) => a - b,
  );
  yield* io.log(`${group.groupId}  mode ${group.mode}  ${shareIndexes.length} guardians`);
  for (const shareIndex of shareIndexes) {
    yield* reportShare(
      group.mode,
      shareIndex,
      group.guardians.filter((row) => row.shareIndex === shareIndex),
      chainMembers,
    );
  }
});

const reportShare = Effect.fn("guardian.reportShare")(function* (
  mode: GuardianMode,
  shareIndex: number,
  rows: readonly GuardianRow[],
  chainMembers: ReadonlyMap<string, ChainMember> | null,
): Effect.fn.Return<void, never, CliIo> {
  const io = yield* CliIo;
  const first = rows[0];
  if (first === undefined) {
    return;
  }
  const userId = first.guardianUserId;
  const live = rows.filter((row) => stalenessOf(row, chainMembers) === null);
  const gone = rows.filter((row) => stalenessOf(row, chainMembers) !== null);
  const stale = chainMembers !== null && live.length === 0;
  yield* io.log(
    `  ${shareIndex}. ${displayText(userId)} (${countNoun(rows.length, "device")}: ${fingerprintsOf(rows)})${stale ? "  STALE" : ""}`,
  );
  if (stale) {
    const left = rows.some((row) => stalenessOf(row, chainMembers) === "left");
    yield* logWarning(staleShareWarning(userId, left, mode));
  } else if (chainMembers !== null && gone.length > 0) {
    yield* logNote(partiallyRevokedNote(userId, gone, live.length));
  }
});

function fingerprintsOf(rows: readonly GuardianRow[]): string {
  return rows.map((row) => row.guardianKeyFingerprintHex).join(", ");
}

function staleShareWarning(userId: UserId, left: boolean, mode: GuardianMode): string {
  const why = left
    ? "is no longer a member of that project"
    : "has none of these devices on the chain any more";
  const consequence =
    mode === "all" ? " — this all-mode group can no longer restore your reserve key" : "";
  return `${displayText(userId)} ${why}, so their share cannot be opened${consequence}. Remove the group and add it again`;
}

function partiallyRevokedNote(
  userId: UserId,
  gone: readonly GuardianRow[],
  liveCount: number,
): string {
  return `${displayText(userId)}: ${countNoun(gone.length, "sealed device")} (${fingerprintsOf(gone)}) ${gone.length === 1 ? "is" : "are"} no longer active on the chain; the share still opens on the remaining ${liveCount === 1 ? "device" : "devices"}. Consider re-creating the group (\`maruhi guardian remove\` + \`add\`) so the revoked device's copy of the share is retired`;
}

export const guardianListOp = Effect.fn("guardian.guardianListOp")(function* (input: {
  readonly flags: CommonFlags;
}): Effect.fn.Return<void, CliError, CliServices> {
  const io = yield* CliIo;
  const session = yield* openSession(input.flags.server);
  const status = yield* session.client.keyWraps.status({}).pipe(Effect.mapError(toCliError));
  if (status.guardianGroups.length === 0) {
    yield* io.log("No guardian groups. Add one with `maruhi guardian add`");
    return;
  }
  const chainMembers =
    input.flags.project === undefined
      ? null
      : (yield* openMetadataProject(input.flags)).verified.state.members;
  for (const group of status.guardianGroups) {
    yield* reportGroup(
      {
        ...group,
        guardians: group.guardians.map((g) => ({
          ...g,
          guardianUserId: g.guardianUserId,
        })),
      },
      chainMembers,
    );
  }
});

export const guardianRemoveOp = Effect.fn("guardian.guardianRemoveOp")(function* (input: {
  readonly session: CliSession;
  readonly client: MaruhiClient;
  readonly groupId: string;
}): Effect.fn.Return<void, CliError, CliIo | HttpClient.HttpClient> {
  const io = yield* CliIo;
  yield* input.client.keyWraps.guardianDelete({ params: { groupId: input.groupId } }).pipe(
    Effect.catchTag("KeyWrapNotFound", () =>
      Effect.fail(
        cliError("No guardian group with that ID (list them with `maruhi guardian list`)"),
      ),
    ),
    Effect.mapError(toCliError),
  );
  yield* io.log(`Removed guardian group ${displayText(input.groupId)}`);
});

export const guardianWardsOp = Effect.fn("guardian.guardianWardsOp")(function* (input: {
  readonly session: CliSession;
  readonly client: MaruhiClient;
}): Effect.fn.Return<void, CliError, CliIo | HttpClient.HttpClient> {
  const io = yield* CliIo;
  const { wards } = yield* input.client.keyWraps.wards({}).pipe(Effect.mapError(toCliError));
  if (wards.length === 0) {
    yield* io.log("Nobody has made you a guardian");
    return;
  }
  for (const ward of wards) {
    const label =
      ward.wardLogin === null
        ? displayText(ward.wardUserId)
        : `${displayText(ward.wardLogin)} (${displayText(ward.wardUserId)})`;
    yield* io.log(
      `${label}  group ${displayText(ward.groupId)}  mode ${ward.mode}  share ${ward.shareIndex}`,
    );
  }
  yield* io.log(
    "When one of them asks you to help restore their reserve key, run `maruhi guardian approve` with the code they send you",
  );
});

function ensureApproveCeremonyAllowed(io: CliIoShape): Effect.Effect<void, CliError, Stdio.Stdio> {
  return ensureSensitiveTerminalAllowed({
    agent: io.agentProfile(),
    stderrIsTerminal: io.stderrIsTerminal(),
    agentError:
      "Refused to approve a key handoff because an AI agent environment was detected (approving hands out key material; run this yourself on a human interactive terminal)",
    terminalError:
      "Key handoff approvals are only allowed on an interactive terminal (stdin, stdout, and stderr must all be terminals; pipes, redirects, CI, and AI agents are refused)",
  });
}

interface ApprovalTarget {
  readonly requestId: string;
  readonly ephemeralPublicKey: EncryptionKey;
  readonly wardUserId: UserId;
  readonly wardLabel: string;
  readonly roles: readonly {
    readonly groupId: string;
    readonly mode: GuardianMode;
    readonly shareIndex: number;
  }[];
}

const resolveApprovalTarget = Effect.fn("guardian.resolveApprovalTarget")(function* (
  client: MaruhiClient,
  code: string,
): Effect.fn.Return<ApprovalTarget, CliError, HttpClient.HttpClient> {
  const decoded = yield* cryptoEffect(() => decodeHandoffCode(code)).pipe(
    Effect.mapError(() =>
      cliError(
        "The handoff code is malformed (58 characters in groups of 4; hyphens, spaces, and letter case are ignored). Copy it again from the requesting device",
      ),
    ),
  );
  const requestId = decoded;
  const lookup = yield* client.keyWraps.handoffLookup({ params: { requestId } }).pipe(
    Effect.catchTag("HandoffNotFound", () =>
      Effect.fail(
        cliError(
          "No pending handoff request matches this code (it is unknown, expired, or you are not one of the requester's guardians)",
        ),
      ),
    ),
    Effect.mapError(toCliError),
  );
  const servedKey = decodeHex(lookup.ephemeralPubHex) ?? new Uint8Array(0);
  yield* cryptoEffect(() =>
    verifyHandoffEphemeralKey({ requestIdHex: requestId, ephemeralPublicKey: servedKey }),
  ).pipe(
    Effect.mapError(() =>
      evidenceError(
        "The server returned a handoff key that does not match the code you were given (CRYPTO_SPEC §8.4). Nothing was sealed. The server, or someone who controls it, may be trying to redirect the reserve key — do not approve; tell the requester out of band",
      ),
    ),
  );
  const ephemeralPublicKey = yield* cryptoEffect(() => importEncryptionPublicKey(servedKey)).pipe(
    Effect.mapError(() => cliError("The handoff key the server returned is not usable")),
  );
  return {
    requestId,
    ephemeralPublicKey,
    wardUserId: lookup.wardUserId,
    wardLabel:
      lookup.wardLogin === null
        ? displayText(lookup.wardUserId)
        : `${displayText(lookup.wardLogin)} (${displayText(lookup.wardUserId)})`,
    roles: lookup.roles,
  };
});

const confirmApproval = Effect.fn("guardian.confirmApproval")(function* (
  io: CliIoShape,
  target: ApprovalTarget,
): Effect.fn.Return<void, CliError> {
  const groups = target.roles.map(
    (role) => `${displayText(role.groupId)} (${role.mode}, share ${role.shareIndex})`,
  );
  yield* io.log(`Handoff request from ${target.wardLabel} — you are their guardian`);
  yield* io.log(`  groups: ${groups.join(", ")}`);
  yield* io.log(
    "Confirm out of band (e.g. a call to a number you already know) that this person asked you for the approval right now. Anyone who took over their account could show you this code",
  );
  const answer = yield* io.promptLine({
    prompt: `Type yes to approve the handoff for ${target.wardLabel}: `,
  });
  if (answer.trim() !== "yes") {
    return yield* Effect.fail(cliError("The handoff approval was cancelled (nothing was sent)"));
  }
});

function sendApproval(input: {
  readonly client: MaruhiClient;
  readonly requestId: string;
  readonly approverKeyFingerprintHex: KeyFingerprintHex;
  readonly source: string;
  readonly shareIndex: number;
  readonly sealed: { readonly enc: Uint8Array; readonly ciphertext: Uint8Array };
}): Effect.Effect<void, CliError, HttpClient.HttpClient> {
  return input.client.keyWraps
    .handoffApprove({
      params: { requestId: input.requestId },
      payload: {
        source: input.source,
        shareIndex: input.shareIndex,
        approverKeyFingerprintHex: input.approverKeyFingerprintHex,
        encHex: encodeHex(input.sealed.enc),
        ciphertextHex: encodeHex(input.sealed.ciphertext),
      },
    })
    .pipe(
      Effect.catchTag("HandoffConflict", () =>
        Effect.fail(cliError("This request was already approved from this account")),
      ),
      Effect.catchTag("KeyWrapRateLimited", (error) =>
        Effect.fail(
          cliError(
            `The approval limit was reached. Retry after ${error.retryAfterSeconds} seconds`,
          ),
        ),
      ),
      Effect.mapError(toCliError),
    );
}

function ownDeviceShare(
  share: {
    readonly deviceShares: readonly {
      readonly guardianKeyFingerprintHex: string;
      readonly encHex: string;
      readonly ciphertextHex: string;
    }[];
  },
  masterKeys: MasterKeys,
): { readonly encHex: string; readonly ciphertextHex: string } | null {
  const mine = share.deviceShares.find(
    (row) => row.guardianKeyFingerprintHex === masterKeys.fingerprintHex,
  );
  return mine === undefined ? null : { encHex: mine.encHex, ciphertextHex: mine.ciphertextHex };
}

const approveAsGuardian = Effect.fn("guardian.approveAsGuardian")(function* (input: {
  readonly client: MaruhiClient;
  readonly target: ApprovalTarget;
  readonly masterKeys: MasterKeys;
  readonly selfUserId: UserId;
}): Effect.fn.Return<void, CliError, CliIo | HttpClient.HttpClient> {
  const io = yield* CliIo;
  for (const role of input.target.roles) {
    const share = yield* input.client.keyWraps
      .myShare({ params: { groupId: role.groupId } })
      .pipe(Effect.mapError(toCliError));
    const mine = ownDeviceShare(share, input.masterKeys);
    if (mine === null) {
      return yield* Effect.fail(
        cliError(
          `Your share of group ${displayText(role.groupId)} is not sealed to this device (fingerprint ${input.masterKeys.fingerprintHex}). Approve from one of your devices it was sealed to, or ask ${input.target.wardLabel} to re-add the group after this device was registered`,
        ),
      );
    }
    const opened = yield* openOwnGuardianShare({
      masterKeys: input.masterKeys,
      wrapped: yield* decodeWrapped(mine),
      context: {
        userId: input.target.wardUserId,
        groupId: role.groupId,
        mode: role.mode,
        shareIndex: role.shareIndex,
        guardianUserId: input.selfUserId,
      },
    });
    const sealed = yield* sealForRequester({
      ephemeralPublicKey: input.target.ephemeralPublicKey,
      value: opened,
      context: {
        userId: input.target.wardUserId,
        requestId: input.target.requestId,
        source: role.groupId,
        shareIndex: role.shareIndex,
        approverUserId: input.selfUserId,
      },
    });
    yield* sendApproval({
      client: input.client,
      requestId: input.target.requestId,
      approverKeyFingerprintHex: input.masterKeys.fingerprintHex,
      source: role.groupId,
      shareIndex: role.shareIndex,
      sealed,
    });
    yield* io.log(
      `Approved share ${role.shareIndex} of group ${displayText(role.groupId)}${role.mode === "all" ? " (the other guardians must approve too)" : ""}`,
    );
  }
  yield* logNote(
    "the approval was sealed to the requester's one-time key and nothing was stored on this device",
  );
});

export const guardianApproveOp = Effect.fn("guardian.guardianApproveOp")(function* (input: {
  readonly session: CliSession;
  readonly client: MaruhiClient;
  readonly code: string;
}): Effect.fn.Return<void, CliError, Keychain | CliIo | Stdio.Stdio | HttpClient.HttpClient> {
  const io = yield* CliIo;
  yield* ensureApproveCeremonyAllowed(io);
  const target = yield* resolveApprovalTarget(input.client, input.code);
  if (target.wardUserId === input.session.userId) {
    return yield* Effect.fail(
      cliError(
        "This handoff request is your own. Only your guardians can approve it (device migration no longer goes through a handoff — register a new device with `maruhi device add` / `maruhi device approve`)",
      ),
    );
  }
  const masterKeys = yield* loadMasterKeys(input.session);
  yield* confirmApproval(io, target);
  yield* approveAsGuardian({
    client: input.client,
    target,
    masterKeys,
    selfUserId: input.session.userId,
  });
});
