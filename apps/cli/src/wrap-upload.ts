import type { WrappedDek } from "@maruhi/api-schema";
import type { EnvironmentId, ProjectId } from "@maruhi/core";
import { Effect } from "effect";

import type { MaruhiClient } from "./api.ts";
import { wrapParts } from "./dek-wrap.ts";
import type { CliError } from "./errors.ts";
import { toCliError } from "./failure.ts";

export interface StagedWrapSet {
  readonly deks: readonly WrappedDek[];
  readonly wrapUploadId: string;
}

export const stageWrapUpload = Effect.fn("wrap-upload.stageWrapUpload")(function* (
  client: MaruhiClient,
  input: {
    readonly projectId: ProjectId;
    readonly environmentId: EnvironmentId;
    readonly epoch: number;
    readonly deks: readonly WrappedDek[];
  },
): Effect.fn.Return<StagedWrapSet, CliError> {
  const params = { projectId: input.projectId, environmentId: input.environmentId };
  const opened = yield* client.wrapUploads
    .open({ params, payload: { epoch: input.epoch } })
    .pipe(Effect.mapError(toCliError));
  for (const part of wrapParts(input.deks)) {
    yield* client.wrapUploads
      .part({ params: { ...params, uploadId: opened.uploadId }, payload: { deks: part } })
      .pipe(Effect.mapError(toCliError));
  }
  return { deks: input.deks, wrapUploadId: opened.uploadId };
});
