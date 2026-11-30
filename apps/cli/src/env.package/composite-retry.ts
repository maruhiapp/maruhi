import {
  AuditHeadNotReadyError,
  ChainHeadConflictError,
  DekWrapRejectedError,
} from "@maruhi/api-schema";
import type { ChainMember } from "@maruhi/crypto";
import { Effect } from "effect";

import { resyncExtended, type VerifiedProject } from "../chain-sync.ts";
import type { CliError } from "../errors.ts";
import type { StagedWrapSet } from "../wrap-upload.ts";

export interface CompositeState {
  readonly verified: VerifiedProject;
  readonly member: ChainMember;
  readonly wraps: StagedWrapSet;
}

export type CompositeConflict = "head-conflict" | "upload-lost";

export function classifyCompositeConflict(error: unknown): CompositeConflict | null {
  if (error instanceof ChainHeadConflictError || error instanceof AuditHeadNotReadyError) {
    return "head-conflict";
  }
  return error instanceof DekWrapRejectedError && error.reason === "upload-unknown"
    ? "upload-lost"
    : null;
}

export const recoverComposite = Effect.fn("composite-retry.recoverComposite")(function* (
  state: CompositeState,
  conflict: CompositeConflict,
  input: {
    readonly resync: Effect.Effect<VerifiedProject, CliError>;
    readonly recheck: (resynced: VerifiedProject) => Effect.Effect<ChainMember, CliError>;
    readonly stageWraps: (
      resynced: VerifiedProject,
      previous: { readonly wraps: StagedWrapSet; readonly uploadLost: boolean } | null,
    ) => Effect.Effect<StagedWrapSet, CliError>;
  },
): Effect.fn.Return<CompositeState, CliError> {
  const resynced = yield* resyncExtended(input.resync, state.verified);
  const member = yield* input.recheck(resynced);
  const wraps = yield* input.stageWraps(resynced, {
    wraps: state.wraps,
    uploadLost: conflict === "upload-lost",
  });
  return { verified: resynced, member, wraps };
});

export function compositeExhaustedMessage(subject: string, attempts: number): string {
  return `${subject} kept being rejected with retryable conflicts (a chain-head conflict, audit-head materialization in progress, or a lost DEK-wrap upload) after ${attempts} attempts. Wait a moment and re-run — server-side progress is preserved`;
}
