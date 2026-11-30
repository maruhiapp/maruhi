import type { WrappedDek } from "@maruhi/api-schema";
import type { EnvironmentId, ProjectId } from "@maruhi/core";
import { Effect } from "effect";

import type { MaruhiClient } from "./api.ts";
import type { CliError } from "./errors.ts";
import { toCliError } from "./failure.ts";

export const WRAPS_PER_PART = 1_000;

export const PART_BYTES = 4 * 1024 * 1024;

export interface StagedWrapSet {
  readonly deks: readonly WrappedDek[];
  readonly wrapUploadId: string;
}

export function wrapParts(wraps: readonly WrappedDek[]): readonly (readonly WrappedDek[])[] {
  const parts: WrappedDek[][] = [];
  let current: WrappedDek[] = [];
  let currentBytes = 0;
  for (const wrap of wraps) {
    const bytes = JSON.stringify(wrap).length + 1;
    if (current.length > 0 && (current.length >= WRAPS_PER_PART || currentBytes + bytes > PART_BYTES)) {
      parts.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(wrap);
    currentBytes += bytes;
  }
  if (current.length > 0) {
    parts.push(current);
  }
  return parts;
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
