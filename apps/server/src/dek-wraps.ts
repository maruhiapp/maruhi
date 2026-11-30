import type { EnvironmentId, ProjectId, UserId } from "@maruhi/core";
import { cryptoEffect } from "@maruhi/core";
import type { ChainMember, ChainState, KeyFingerprintHex } from "@maruhi/crypto";
import {
  decodeHex,
  deviceReceivesEnvironment,
  importSigningPublicKey,
  verifyDekWrapSignature,
  wrapRecipientsOf,
} from "@maruhi/crypto";
import { Effect } from "effect";

import type { AuditEventInput } from "./audit-store.ts";
import type {
  DataActor,
  DataRejection,
  DekRecipientClass,
  DekWrapInput,
  MemberWithDevice,
} from "./data.package/index.ts";
import {
  dataEvent,
  DataStore,
  dekRecipientTarget,
  rejectData,
  withSigningDevice,
} from "./data.package/index.ts";
import { MAX_DEK_WRAPS_PER_REQUEST, MAX_DEK_WRAPS_PER_UPLOAD } from "./policy.ts";
import { ensureWrapRowCapacity } from "./quotas.ts";

export function wrapRefKey(ref: {
  readonly epoch: number;
  readonly recipientClass: DekRecipientClass;
  readonly recipientUserId: UserId | KeyFingerprintHex;
  readonly recipientEncPubDigestHex: string;
}): string {
  return `${ref.epoch}:${ref.recipientClass}:${ref.recipientUserId}:${ref.recipientEncPubDigestHex}`;
}

function wrapStorageKey(ref: {
  readonly epoch: number;
  readonly recipientUserId: UserId | KeyFingerprintHex;
  readonly recipientEncPubDigestHex: string;
}): string {
  return `${ref.epoch}:${ref.recipientUserId}:${ref.recipientEncPubDigestHex}`;
}

export function expectedWrapRecipientCount(
  state: ChainState,
  environmentId: EnvironmentId,
): number {
  return wrapRecipientsOf(state, environmentId).length;
}

export function checkWrapRequestCount(count: number): DataRejection | null {
  if (count > MAX_DEK_WRAPS_PER_REQUEST) {
    return {
      kind: "limit-exceeded",
      resource: "dek-wraps-per-request",
      limit: MAX_DEK_WRAPS_PER_REQUEST,
    };
  }
  return null;
}

export function checkWrapUploadCount(count: number): DataRejection | null {
  if (count > MAX_DEK_WRAPS_PER_UPLOAD) {
    return {
      kind: "limit-exceeded",
      resource: "dek-wraps-per-upload",
      limit: MAX_DEK_WRAPS_PER_UPLOAD,
    };
  }
  return null;
}

function checkServerRecipient(
  state: ChainState,
  environmentId: EnvironmentId,
  wrap: Extract<DekWrapInput, { readonly recipientClass: "server" }>,
): DataRejection | null {
  const grant = state.serverGrants.get(wrap.recipientUserId);
  if (grant === undefined) {
    return { kind: "dek-wrap-rejected", reason: "recipient-not-granted" };
  }
  if (grant.serverEncPubDigestHex !== wrap.recipientEncPubDigestHex) {
    return { kind: "dek-wrap-rejected", reason: "recipient-key-mismatch" };
  }
  if (!grant.scopeEnvironmentIds.includes(environmentId)) {
    return { kind: "dek-wrap-rejected", reason: "scope-out-of-range" };
  }
  return null;
}

function checkMemberRecipient(
  state: ChainState,
  environmentId: EnvironmentId,
  wrap: Extract<DekWrapInput, { readonly recipientClass: "member" }>,
): DataRejection | null {
  const member = state.members.get(wrap.recipientUserId);
  if (member === undefined) {
    return { kind: "dek-wrap-rejected", reason: "recipient-not-member" };
  }
  const device = [...member.devices.values()].find(
    (candidate) => candidate.encPubDigestHex === wrap.recipientEncPubDigestHex,
  );
  if (device === undefined) {
    return { kind: "dek-wrap-rejected", reason: "recipient-key-mismatch" };
  }
  if (!deviceReceivesEnvironment(member, device, environmentId)) {
    return { kind: "dek-wrap-rejected", reason: "scope-out-of-range" };
  }
  return null;
}

function checkWrapRecipient(
  state: ChainState,
  environmentId: EnvironmentId,
  wrap: DekWrapInput,
): DataRejection | null {
  return wrap.recipientClass === "server"
    ? checkServerRecipient(state, environmentId, wrap)
    : checkMemberRecipient(state, environmentId, wrap);
}

export function allRecipientsAreOwnDevices(
  caller: ChainMember,
  wraps: readonly DekWrapInput[],
): boolean {
  const ownKeys = new Set([...caller.devices.values()].map((device) => device.encPubDigestHex));
  return wraps.every(
    (wrap) =>
      wrap.recipientClass === "member" &&
      wrap.recipientUserId === caller.userId &&
      ownKeys.has(wrap.recipientEncPubDigestHex),
  );
}

function checkOneWrap(
  state: ChainState,
  environmentId: EnvironmentId,
  epochs: { readonly min: number; readonly max: number },
  wrap: DekWrapInput,
  seen: Set<string>,
): DataRejection | null {
  if (wrap.epoch < epochs.min || wrap.epoch > epochs.max) {
    return { kind: "dek-wrap-rejected", reason: "epoch-out-of-range" };
  }
  const recipientRejection = checkWrapRecipient(state, environmentId, wrap);
  if (recipientRejection !== null) {
    return recipientRejection;
  }
  const key = wrapStorageKey(wrap);
  if (seen.has(key)) {
    return { kind: "dek-wrap-rejected", reason: "duplicate-recipient" };
  }
  seen.add(key);
  return null;
}

export function checkWrapRecipients(
  state: ChainState,
  environmentId: EnvironmentId,
  epochs: { readonly min: number; readonly max: number },
  wraps: readonly DekWrapInput[],
): DataRejection | null {
  const seen = new Set<string>();
  for (const wrap of wraps) {
    const rejection = checkOneWrap(state, environmentId, epochs, wrap, seen);
    if (rejection !== null) {
      return rejection;
    }
  }
  return null;
}

const verifyOneWrapSignature = (
  projectId: ProjectId,
  environmentId: EnvironmentId,
  signer: MemberWithDevice,
  signerPublicKey: CryptoKey,
  wrap: DekWrapInput,
) =>
  cryptoEffect(() =>
    verifyDekWrapSignature({
      context: {
        suite: wrap.suite,
        projectId,
        environmentId,
        epoch: wrap.epoch,
        recipientUserId: wrap.recipientUserId,
        recipientEncPubDigestHex: wrap.recipientEncPubDigestHex,
        encHex: wrap.encHex,
        ciphertextHex: wrap.ciphertextHex,
        signerUserId: signer.userId,
      },
      signatureHex: wrap.signatureHex,
      signerPublicKey,
    }),
  ).pipe(
    Effect.mapError(() => rejectData({ kind: "dek-wrap-rejected", reason: "signature-invalid" })),
  );

const importSignerKey = Effect.fn("dek-wraps.importSignerKey")(function* (
  signer: MemberWithDevice,
) {
  const signerKeyBytes = decodeHex(signer.sigPubHex);
  if (signerKeyBytes === null) {
    return yield* Effect.die(new Error("chain-derived signing key is not valid hex"));
  }
  return yield* cryptoEffect(() => importSigningPublicKey(signerKeyBytes)).pipe(Effect.orDie);
});

export const ensureWrapSignatures = Effect.fn("dek-wraps.ensureWrapSignatures")(function* (
  projectId: ProjectId,
  environmentId: EnvironmentId,
  caller: ChainMember,
  wraps: readonly DekWrapInput[],
) {
  const [first, ...rest] = wraps;
  if (first === undefined) {
    return null;
  }
  const { device: signer, value: signerPublicKey } = yield* withSigningDevice(caller, (candidate) =>
    Effect.gen(function* () {
      const key = yield* importSignerKey(candidate);
      yield* verifyOneWrapSignature(projectId, environmentId, candidate, key, first);
      return key;
    }),
  );
  for (const wrap of rest) {
    yield* verifyOneWrapSignature(projectId, environmentId, signer, signerPublicKey, wrap);
  }
  return signer;
});

const ensureEpochUnoccupied = Effect.fn("dek-wraps.ensureEpochUnoccupied")(function* (
  environmentId: EnvironmentId,
  epoch: number,
) {
  const store = yield* DataStore;
  const occupied = yield* store.firstWrapOfEpoch(environmentId, epoch);
  if (occupied !== null) {
    return yield* rejectData({ kind: "dek-wrap-exists", epoch, ...occupied });
  }
});

const checkAppendedWraps = Effect.fn("dek-wraps.checkAppendedWraps")(function* (
  environmentId: EnvironmentId,
  wraps: readonly DekWrapInput[],
) {
  const store = yield* DataStore;
  for (const epoch of new Set(wraps.map((wrap) => wrap.epoch))) {
    if ((yield* store.countWrapsForEpoch(environmentId, epoch)) === 0) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "epoch-unregistered" });
    }
  }
  for (const wrap of wraps) {
    const stored = yield* store.wrapStoredRecipient(
      environmentId,
      wrap.epoch,
      wrap.recipientUserId,
      wrap.recipientEncPubDigestHex,
    );
    if (stored !== null) {
      return yield* rejectData({
        kind: "dek-wrap-exists",
        epoch: wrap.epoch,
        recipientUserId: wrap.recipientUserId,
        storedRecipientEncPubDigestHex: stored.recipientEncPubDigestHex,
      });
    }
  }
});

interface WrapSetContext {
  readonly projectId: ProjectId;
  readonly environmentId: EnvironmentId;
  readonly state: ChainState;
  readonly caller: ChainMember;
}

export const ensureAppendedWrapsAcceptable = Effect.fn("dek-wraps.ensureAppendedWrapsAcceptable")(
  function* (
    input: WrapSetContext & { readonly epochs: { readonly min: number; readonly max: number } },
    wraps: readonly DekWrapInput[],
  ) {
    const rejection = checkWrapRecipients(input.state, input.environmentId, input.epochs, wraps);
    if (rejection !== null) {
      return yield* rejectData(rejection);
    }
    yield* ensureWrapRowCapacity(wraps.length);
    yield* checkAppendedWraps(input.environmentId, wraps);
    return yield* ensureWrapSignatures(input.projectId, input.environmentId, input.caller, wraps);
  },
);

export const ensureInitialWrapSetAcceptable = Effect.fn("dek-wraps.ensureInitialWrapSetAcceptable")(
  function* (
    input: WrapSetContext & {
      readonly epoch: number;
      readonly signerKeyFingerprintHex: KeyFingerprintHex;
    },
    wraps: readonly DekWrapInput[],
  ) {
    yield* ensureEpochUnoccupied(input.environmentId, input.epoch);
    const epochs = { min: input.epoch, max: input.epoch };
    const rejection = checkWrapRecipients(input.state, input.environmentId, epochs, wraps);
    if (rejection !== null) {
      return yield* rejectData(rejection);
    }
    if (wraps.length !== expectedWrapRecipientCount(input.state, input.environmentId)) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "recipient-missing" });
    }
    const signer = yield* ensureWrapSignatures(
      input.projectId,
      input.environmentId,
      input.caller,
      wraps,
    );
    if (signer === null || signer.keyFingerprintHex !== input.signerKeyFingerprintHex) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "signature-invalid" });
    }
    yield* ensureWrapRowCapacity(wraps.length);
    return signer;
  },
);

export function dekRegisteredEvent(
  actor: DataActor,
  signer: { readonly keyFingerprintHex: KeyFingerprintHex },
  nowMs: number,
  environmentId: EnvironmentId,
  wrap: DekWrapInput,
): AuditEventInput {
  return dataEvent(actor, nowMs, {
    event: "dek.registered",
    environmentId,
    epoch: wrap.epoch,
    ...dekRecipientTarget(wrap),
    actorKeyFingerprintHex: signer.keyFingerprintHex,
  });
}
