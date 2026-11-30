import type { EnvironmentId } from "@maruhi/core";
import type { ChainState } from "@maruhi/crypto";
import { scopeIncludesEnvironment } from "@maruhi/crypto";
import { Clock, Effect } from "effect";

import { AuditStore } from "../audit-store.ts";
import type {
  DataActor,
  DekWrapInput,
  MemberWithDevice,
  StoredWrapUpload,
} from "../data.package/index.ts";
import {
  DataStore,
  deviceOf,
  ensureDevicePermission,
  rejectData,
  requireMemberState,
  roleAtLeast,
} from "../data.package/index.ts";
import {
  checkWrapRecipients,
  checkWrapRequestCount,
  checkWrapUploadCount,
  dekRegisteredEvent,
  ensureWrapSetAcceptable,
  ensureWrapSignatures,
} from "../dek-wraps.ts";
import type { StateCache } from "../do/chain-store.ts";
import { randomHexSync } from "../ids.ts";
import { MAX_STAGED_WRAP_BYTES_PER_PROJECT, WRAP_UPLOAD_LIFETIME_MS } from "../policy.ts";
import { requireActiveEnvironment } from "../quotas.ts";
import { ensureStorageAdmitsGrowth } from "../storage-guard.ts";

export interface WrapUploadOpened {
  readonly uploadId: string;
  readonly expiresAtMs: number;
}

export interface WrapUploadStaged {
  readonly wrapCount: number;
  readonly expiresAtMs: number;
}

function uploadCanCommit(state: ChainState, upload: StoredWrapUpload, nowMs: number): boolean {
  if (upload.expiresAtMs <= nowMs) {
    return false;
  }
  const owner = state.members.get(upload.ownerUserId);
  if (owner === undefined || !roleAtLeast(owner.role, "member")) {
    return false;
  }
  return (
    upload.signerKeyFingerprintHex === null || owner.devices.has(upload.signerKeyFingerprintHex)
  );
}

const sweepWrapUploads = Effect.fn("programs-wrap-upload.sweepWrapUploads")(function* (
  state: ChainState,
  nowMs: number,
) {
  const store = yield* DataStore;
  const uploads = yield* store.listWrapUploads;
  const dropped = uploads.filter((upload) => !uploadCanCommit(state, upload, nowMs));
  if (dropped.length > 0) {
    yield* Effect.sync(() => {
      for (const upload of dropped) {
        store.deleteWrapUpload(upload.uploadId);
      }
    });
  }
});

const findOwnUpload = Effect.fn("programs-wrap-upload.findOwnUpload")(function* (
  actor: DataActor,
  environmentId: EnvironmentId,
  uploadId: string,
) {
  const store = yield* DataStore;
  const upload = yield* store.findWrapUpload(uploadId);
  if (
    upload === null ||
    upload.ownerUserId !== actor.userId ||
    upload.environmentId !== environmentId
  ) {
    return null;
  }
  return upload;
});

const requireOwnUpload = Effect.fn("programs-wrap-upload.requireOwnUpload")(function* (
  actor: DataActor,
  environmentId: EnvironmentId,
  uploadId: string,
  cache: StateCache,
) {
  const context = yield* requireMemberState(actor.userId, "member", cache);
  const nowMs = yield* Clock.currentTimeMillis;
  yield* sweepWrapUploads(context.state, nowMs);
  const upload = yield* findOwnUpload(actor, environmentId, uploadId);
  if (upload === null) {
    return yield* rejectData({ kind: "wrap-upload-not-found" });
  }
  return { ...context, nowMs, upload };
});

function openableEpochs(
  state: ChainState,
  environmentId: EnvironmentId,
): { readonly kind: "live"; readonly maxEpoch: number } | { readonly kind: "new" } | null {
  const environment = state.environments.get(environmentId);
  if (environment === undefined) {
    return { kind: "new" };
  }
  if (environment.deletedAtSeq !== null) {
    return null;
  }
  return { kind: "live", maxEpoch: environment.currentEpoch + 1 };
}

export const openWrapUploadProgram = Effect.fn("programs-wrap-upload.openWrapUploadProgram")(
  function* (actor: DataActor, environmentId: EnvironmentId, epoch: number, cache: StateCache) {
    const { state, member } = yield* requireMemberState(actor.userId, "member", cache);
    const target = openableEpochs(state, environmentId);
    const inScope =
      target?.kind === "new"
        ? member.scope.kind === "all"
        : scopeIncludesEnvironment(member.scope, environmentId);
    if (!inScope) {
      return yield* rejectData({ kind: "insufficient-scope" });
    }
    if (target === null) {
      return yield* rejectData({ kind: "environment-not-found", environmentId });
    }
    const maxEpoch = target.kind === "new" ? 1 : target.maxEpoch;
    if (epoch > maxEpoch) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "epoch-out-of-range" });
    }
    const nowMs = yield* Clock.currentTimeMillis;
    yield* sweepWrapUploads(state, nowMs);
    const store = yield* DataStore;
    const opened: WrapUploadOpened = {
      uploadId: randomHexSync(16),
      expiresAtMs: nowMs + WRAP_UPLOAD_LIFETIME_MS,
    };
    yield* Effect.sync(() => {
      store.replaceWrapUpload(
        {
          uploadId: opened.uploadId,
          ownerUserId: actor.userId,
          environmentId,
          epoch,
          expiresAtMs: opened.expiresAtMs,
        },
        nowMs,
      );
    });
    return opened;
  },
);

function stagedBytesOf(wrap: DekWrapInput): number {
  return (
    wrap.recipientUserId.length +
    wrap.recipientEncPubDigestHex.length +
    wrap.encHex.length +
    wrap.ciphertextHex.length +
    wrap.signatureHex.length
  );
}

function sameStagedWrap(staged: DekWrapInput, wrap: DekWrapInput): boolean {
  return (
    staged.recipientClass === wrap.recipientClass &&
    staged.suite === wrap.suite &&
    staged.encHex === wrap.encHex &&
    staged.ciphertextHex === wrap.ciphertextHex &&
    staged.signatureHex === wrap.signatureHex
  );
}

const newWrapsOfPart = Effect.fn("programs-wrap-upload.newWrapsOfPart")(function* (
  uploadId: string,
  wraps: readonly DekWrapInput[],
) {
  const store = yield* DataStore;
  const fresh: DekWrapInput[] = [];
  for (const wrap of wraps) {
    const staged = yield* store.stagedWrap(
      uploadId,
      wrap.recipientUserId,
      wrap.recipientEncPubDigestHex,
    );
    if (staged === null) {
      fresh.push(wrap);
    } else if (!sameStagedWrap(staged, wrap)) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "duplicate-recipient" });
    }
  }
  return fresh;
});

const ensurePartFits = Effect.fn("programs-wrap-upload.ensurePartFits")(function* (
  uploadId: string,
  fresh: readonly DekWrapInput[],
) {
  const store = yield* DataStore;
  const countRejection = checkWrapUploadCount(
    (yield* store.uploadWrapCount(uploadId)) + fresh.length,
  );
  if (countRejection !== null) {
    return yield* rejectData(countRejection);
  }
  const addedBytes = fresh.reduce((sum, wrap) => sum + stagedBytesOf(wrap), 0);
  if ((yield* store.stagedWrapBytes) + addedBytes > MAX_STAGED_WRAP_BYTES_PER_PROJECT) {
    return yield* rejectData({
      kind: "limit-exceeded",
      resource: "staged-wrap-bytes",
      limit: MAX_STAGED_WRAP_BYTES_PER_PROJECT,
    });
  }
});

export const stageWrapPartProgram = Effect.fn("programs-wrap-upload.stageWrapPartProgram")(
  function* (
    actor: DataActor,
    environmentId: EnvironmentId,
    uploadId: string,
    wraps: readonly DekWrapInput[],
    cache: StateCache,
  ) {
    const { state, member, projectId, upload } = yield* requireOwnUpload(
      actor,
      environmentId,
      uploadId,
      cache,
    );
    const countRejection = checkWrapRequestCount(wraps.length);
    if (countRejection !== null) {
      return yield* rejectData(countRejection);
    }
    const recipientRejection = checkWrapRecipients(
      state,
      environmentId,
      { min: upload.epoch, max: upload.epoch },
      wraps,
    );
    if (recipientRejection !== null) {
      return yield* rejectData(recipientRejection);
    }
    const signer = yield* ensureWrapSignatures(projectId, environmentId, member, wraps);
    if (
      signer === null ||
      (upload.signerKeyFingerprintHex !== null &&
        signer.keyFingerprintHex !== upload.signerKeyFingerprintHex)
    ) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "signature-invalid" });
    }
    const fresh = yield* newWrapsOfPart(uploadId, wraps);
    yield* ensurePartFits(uploadId, fresh);
    const store = yield* DataStore;
    yield* Effect.sync(() => {
      if (upload.signerKeyFingerprintHex === null) {
        store.setWrapUploadSigner(uploadId, signer.keyFingerprintHex);
      }
      for (const wrap of fresh) {
        store.insertStagedWrap(uploadId, wrap, stagedBytesOf(wrap));
      }
    });
    const staged: WrapUploadStaged = {
      wrapCount: yield* store.uploadWrapCount(uploadId),
      expiresAtMs: upload.expiresAtMs,
    };
    return staged;
  },
);

export const stagedWrapsForComposite = Effect.fn("programs-wrap-upload.stagedWrapsForComposite")(
  function* (input: {
    readonly actor: DataActor;
    readonly state: ChainState;
    readonly environmentId: EnvironmentId;
    readonly uploadId: string;
    readonly establishedEpoch: number;
    readonly member: MemberWithDevice;
  }) {
    const nowMs = yield* Clock.currentTimeMillis;
    yield* sweepWrapUploads(input.state, nowMs);
    const upload = yield* findOwnUpload(input.actor, input.environmentId, input.uploadId);
    if (upload === null) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "upload-unknown" });
    }
    if (upload.epoch !== input.establishedEpoch) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "epoch-out-of-range" });
    }
    if (upload.signerKeyFingerprintHex === null) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "recipient-missing" });
    }
    if (upload.signerKeyFingerprintHex !== input.member.keyFingerprintHex) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "signature-invalid" });
    }
    const store = yield* DataStore;
    return yield* store.listStagedWraps(upload);
  },
);

export const commitWrapUploadProgram = Effect.fn("programs-wrap-upload.commitWrapUploadProgram")(
  function* (actor: DataActor, environmentId: EnvironmentId, uploadId: string, cache: StateCache) {
    const { state, member, projectId, nowMs, upload } = yield* requireOwnUpload(
      actor,
      environmentId,
      uploadId,
      cache,
    );
    if (upload.signerKeyFingerprintHex === null) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "recipient-missing" });
    }
    const signingDevice = deviceOf(member, upload.signerKeyFingerprintHex);
    if (signingDevice === undefined) {
      return yield* rejectData({ kind: "wrap-upload-not-found" });
    }
    yield* ensureDevicePermission(signingDevice, "member", environmentId);
    yield* requireActiveEnvironment(environmentId);
    yield* ensureStorageAdmitsGrowth;
    const currentEpoch = state.environments.get(environmentId)?.currentEpoch ?? 0;
    if (upload.epoch > currentEpoch) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "epoch-out-of-range" });
    }
    const store = yield* DataStore;
    const wraps = yield* store.listStagedWraps(upload);
    const signer = yield* ensureWrapSetAcceptable(
      {
        projectId,
        environmentId,
        state,
        caller: member,
        epochs: { min: upload.epoch, max: upload.epoch },
        registration: "initial",
      },
      wraps,
    );
    if (signer === null || signer.keyFingerprintHex !== signingDevice.keyFingerprintHex) {
      return yield* rejectData({ kind: "dek-wrap-rejected", reason: "signature-invalid" });
    }
    const audit = yield* AuditStore;
    yield* Effect.sync(() => {
      for (const wrap of wraps) {
        store.write.insertWrap(environmentId, wrap, signer, nowMs);
      }
      store.deleteWrapUpload(uploadId);
      audit.appendManySync(
        wraps.map((wrap) => dekRegisteredEvent(actor, signer, nowMs, environmentId, wrap)),
      );
    });
  },
);
