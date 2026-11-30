import { maruhiApi } from "@maruhi/api-schema";
import { Effect } from "effect";
import { HttpApiBuilder } from "effect/http-api";

import { callProjectData, noContent } from "../data.package/index.ts";
import type { WrapUploadOpened, WrapUploadStaged } from "../programs/programs-wrap-upload.ts";

export const wrapUploadsLive = HttpApiBuilder.group(maruhiApi, "wrapUploads", (handlers) =>
  handlers
    .handle("open", ({ params, payload, endpoint }) =>
      callProjectData<WrapUploadOpened>()({
        endpoint,
        projectId: params.projectId,
        permission: "write",
        invoke: (stub, actor) => stub.openWrapUpload(actor, params.environmentId, payload.epoch),
      }),
    )
    .handle("part", ({ params, payload, endpoint }) =>
      callProjectData<WrapUploadStaged>()({
        endpoint,
        projectId: params.projectId,
        permission: "write",
        invoke: (stub, actor) =>
          stub.stageWrapPart(actor, params.environmentId, params.uploadId, payload.deks),
      }),
    )
    .handle("commit", ({ params, endpoint }) =>
      callProjectData<void>()({
        endpoint,
        projectId: params.projectId,
        permission: "write",
        invoke: (stub, actor) =>
          stub.commitWrapUpload(actor, params.environmentId, params.uploadId),
      }).pipe(Effect.as(noContent)),
    ),
);
