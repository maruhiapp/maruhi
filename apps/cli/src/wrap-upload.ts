import { DataLimitExceededError, type WrappedDek } from "@maruhi/api-schema";
import type { EnvironmentId, ProjectId } from "@maruhi/core";
import { Clock, Duration, Effect, Schedule } from "effect";

import type { MaruhiClient } from "./api.ts";
import type { VerifiedProject } from "./chain-sync.ts";
import { wrapParts, wrapRecipientSlots, wrapSlotOf } from "./dek-wrap.ts";
import { cliError, type CliError } from "./errors.ts";
import { toCliError } from "./failure.ts";

const STAGED_BYTES_RETRY_BASE = Duration.seconds(2);

const STAGED_BYTES_RETRY_MAX = Duration.minutes(1);

const OPEN_ATTEMPTS = 2;

export interface StagedWrapSet {
  readonly deks: readonly WrappedDek[];
  readonly wrapUploadId: string;
  readonly expiresAtMs: number;
}

export interface WrapUploadTarget {
  readonly projectId: ProjectId;
  readonly environmentId: EnvironmentId;
  readonly epoch: number;
}

function isStagedBytesRefusal(error: unknown): boolean {
  return error instanceof DataLimitExceededError && error.resource === "staged-wrap-bytes";
}

const sendParts = Effect.fn("wrap-upload.sendParts")(function* (
  client: MaruhiClient,
  target: WrapUploadTarget,
  upload: { readonly uploadId: string; readonly expiresAtMs: number },
  deks: readonly WrappedDek[],
): Effect.fn.Return<"staged" | "upload-lost", CliError> {
  const params = {
    projectId: target.projectId,
    environmentId: target.environmentId,
    uploadId: upload.uploadId,
  };
  for (const part of wrapParts(deks)) {
    const remainingMs = upload.expiresAtMs - (yield* Clock.currentTimeMillis);
    const schedule = Schedule.exponential(STAGED_BYTES_RETRY_BASE).pipe(
      Schedule.modifyDelay(({ duration }: Schedule.Metadata<Duration.Duration, unknown>) =>
        Effect.succeed(Duration.min(duration, STAGED_BYTES_RETRY_MAX)),
      ),
      Schedule.upTo({ duration: Duration.millis(Math.max(remainingMs, 0)) }),
    );
    const sent = yield* client.wrapUploads.part({ params, payload: { deks: part } }).pipe(
      Effect.retry({ while: isStagedBytesRefusal, schedule }),
      Effect.as("staged" as const),
      Effect.catchTag(
        "WrapUploadNotFound",
        () => Effect.succeed("upload-lost" as const),
        (error) => Effect.fail(toCliError(error)),
      ),
    );
    if (sent === "upload-lost") {
      return sent;
    }
  }
  return "staged";
});

const stageWrapUpload = Effect.fn("wrap-upload.stageWrapUpload")(function* (
  client: MaruhiClient,
  target: WrapUploadTarget,
  deks: readonly WrappedDek[],
): Effect.fn.Return<StagedWrapSet, CliError> {
  for (let attempt = 0; attempt < OPEN_ATTEMPTS; attempt += 1) {
    const opened = yield* client.wrapUploads
      .open({
        params: { projectId: target.projectId, environmentId: target.environmentId },
        payload: { epoch: target.epoch },
      })
      .pipe(Effect.mapError(toCliError));
    if ((yield* sendParts(client, target, opened, deks)) === "staged") {
      return { deks, wrapUploadId: opened.uploadId, expiresAtMs: opened.expiresAtMs };
    }
  }
  return yield* Effect.fail(
    cliError(
      "The server dropped the DEK-wrap upload while it was being staged (it expired, or another of your devices opened one). Re-run the command",
    ),
  );
});

export const stageWrapSet = Effect.fn("wrap-upload.stageWrapSet")(function* (
  client: MaruhiClient,
  target: WrapUploadTarget,
  input: {
    readonly verified: VerifiedProject;
    readonly previous: StagedWrapSet | null;
    readonly uploadLost: boolean;
    readonly build: (staged: ReadonlySet<string>) => Effect.Effect<readonly WrappedDek[], CliError>;
  },
): Effect.fn.Return<StagedWrapSet, CliError> {
  const { previous } = input;
  const current = wrapRecipientSlots(input.verified, target.environmentId);
  if (previous === null || !previous.deks.every((wrap) => current.has(wrapSlotOf(wrap)))) {
    return yield* stageWrapUpload(client, target, yield* input.build(new Set()));
  }
  const added = yield* input.build(new Set(previous.deks.map(wrapSlotOf)));
  const deks = [...previous.deks, ...added];
  if (input.uploadLost) {
    return yield* stageWrapUpload(client, target, deks);
  }
  if (added.length === 0) {
    return previous;
  }
  const upload = { uploadId: previous.wrapUploadId, expiresAtMs: previous.expiresAtMs };
  return (yield* sendParts(client, target, upload, added)) === "staged"
    ? { ...previous, deks }
    : yield* stageWrapUpload(client, target, deks);
});
