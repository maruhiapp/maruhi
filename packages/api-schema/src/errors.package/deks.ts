import { Schema } from "effect";

import { Sha256Hex } from "../hex.ts";

export const DekWrapRejectReasonSchema = Schema.Literals([
  "recipient-not-member",
  "recipient-not-granted",
  "recipient-key-mismatch",
  "recipient-missing",
  "duplicate-recipient",
  "epoch-out-of-range",
  "scope-out-of-range",
  "signature-invalid",
  "upload-unknown",
  "epoch-unregistered",
]);

export class DekWrapRejectedError extends Schema.TaggedError<DekWrapRejectedError>()(
  "DekWrapRejected",
  { reason: DekWrapRejectReasonSchema },
  { httpApiStatus: 422 },
) {}

export class DekWrapExistsError extends Schema.TaggedError<DekWrapExistsError>()(
  "DekWrapExists",
  {
    epoch: Schema.Number,
    recipientUserId: Schema.String,
    storedRecipientEncPubDigestHex: Sha256Hex,
  },
  { httpApiStatus: 409 },
) {}

export class WrapUploadNotFoundError extends Schema.TaggedError<WrapUploadNotFoundError>()(
  "WrapUploadNotFound",
  {},
  { httpApiStatus: 404 },
) {}

export class DekWrapNotFoundError extends Schema.TaggedError<DekWrapNotFoundError>()(
  "DekWrapNotFound",
  { epoch: Schema.Number, recipientUserId: Schema.String },
  { httpApiStatus: 404 },
) {}
