import type { EnvironmentId, KeyFingerprintHex, UserId } from "@maruhi/core";
import { Effect } from "effect";

import type { DekWrapInput } from "./data-plane.ts";
import {
  columnValue,
  environmentIdColumn,
  keyFingerprintColumn,
  numberColumn,
  type StoredRow,
  storedSuite,
  stringColumn,
  userIdColumn,
} from "./data-store-rows.ts";

export interface StoredWrapUpload {
  readonly uploadId: string;
  readonly ownerUserId: UserId;
  readonly environmentId: EnvironmentId;
  readonly epoch: number;
  readonly signerKeyFingerprintHex: KeyFingerprintHex | null;
  readonly expiresAtMs: number;
}

export interface WrapUploadOps {
  readonly findWrapUpload: (uploadId: string) => Effect.Effect<StoredWrapUpload | null>;
  readonly listWrapUploads: Effect.Effect<readonly StoredWrapUpload[]>;
  readonly stagedWrapBytes: Effect.Effect<number>;
  readonly uploadWrapCount: (uploadId: string) => Effect.Effect<number>;
  readonly stagedWrap: (
    uploadId: string,
    recipientUserId: string,
    recipientEncPubDigestHex: string,
  ) => Effect.Effect<DekWrapInput | null>;
  readonly listStagedWraps: (upload: StoredWrapUpload) => Effect.Effect<readonly DekWrapInput[]>;
  readonly replaceWrapUpload: (
    upload: Omit<StoredWrapUpload, "signerKeyFingerprintHex">,
    nowMs: number,
  ) => void;
  readonly setWrapUploadSigner: (uploadId: string, signer: KeyFingerprintHex) => void;
  readonly insertStagedWrap: (uploadId: string, wrap: DekWrapInput, stagedBytes: number) => void;
  readonly deleteWrapUpload: (uploadId: string) => void;
}

const UPLOAD_COLUMNS =
  "upload_id, owner_user_id, environment_id, epoch, signer_key_fingerprint, expires_at";

function uploadOf(row: StoredRow): StoredWrapUpload {
  const signer = columnValue(row, "signer_key_fingerprint");
  return {
    uploadId: stringColumn(row, "upload_id"),
    ownerUserId: userIdColumn(row, "owner_user_id"),
    environmentId: environmentIdColumn(row, "environment_id"),
    epoch: numberColumn(row, "epoch"),
    signerKeyFingerprintHex: signer === null ? null : keyFingerprintColumn(row, "signer_key_fingerprint"),
    expiresAtMs: numberColumn(row, "expires_at"),
  };
}

function stagedWrapOf(row: StoredRow, epoch: number): DekWrapInput {
  const body = {
    suite: storedSuite(columnValue(row, "suite")),
    epoch,
    recipientEncPubDigestHex: stringColumn(row, "recipient_enc_pub_digest_hex"),
    encHex: stringColumn(row, "enc_hex"),
    ciphertextHex: stringColumn(row, "ciphertext_hex"),
    signatureHex: stringColumn(row, "signature_hex"),
  };
  return stringColumn(row, "recipient_class") === "server"
    ? {
        ...body,
        recipientClass: "server",
        recipientUserId: keyFingerprintColumn(row, "recipient_user_id"),
      }
    : { ...body, recipientClass: "member", recipientUserId: userIdColumn(row, "recipient_user_id") };
}

function deleteUploadRows(sql: SqlStorage, uploadId: string): void {
  sql.exec("DELETE FROM wrap_upload_wraps WHERE upload_id = ?", uploadId);
  sql.exec("DELETE FROM wrap_uploads WHERE upload_id = ?", uploadId);
}

const STAGED_WRAP_COLUMNS =
  "recipient_class, recipient_user_id, recipient_enc_pub_digest_hex, suite, enc_hex, ciphertext_hex, signature_hex";

export const makeUploadQueries = (sql: SqlStorage): WrapUploadOps => ({
  findWrapUpload: (uploadId) =>
    Effect.sync(() => {
      const row = sql
        .exec(`SELECT ${UPLOAD_COLUMNS} FROM wrap_uploads WHERE upload_id = ?`, uploadId)
        .toArray()[0];
      return row === undefined ? null : uploadOf(row);
    }),
  listWrapUploads: Effect.sync(() =>
    sql
      .exec(`SELECT ${UPLOAD_COLUMNS} FROM wrap_uploads ORDER BY upload_id`)
      .toArray()
      .map(uploadOf),
  ),
  stagedWrapBytes: Effect.sync(() => {
    const row = sql
      .exec("SELECT COALESCE(SUM(staged_bytes), 0) AS n FROM wrap_upload_wraps")
      .toArray()[0];
    return row === undefined ? 0 : numberColumn(row, "n");
  }),
  uploadWrapCount: (uploadId) =>
    Effect.sync(() => {
      const row = sql
        .exec("SELECT COUNT(*) AS n FROM wrap_upload_wraps WHERE upload_id = ?", uploadId)
        .toArray()[0];
      return row === undefined ? 0 : numberColumn(row, "n");
    }),
  stagedWrap: (uploadId, recipientUserId, recipientEncPubDigestHex) =>
    Effect.sync(() => {
      const row = sql
        .exec(
          `SELECT ${STAGED_WRAP_COLUMNS}, u.epoch AS epoch FROM wrap_upload_wraps w
             JOIN wrap_uploads u ON u.upload_id = w.upload_id
           WHERE w.upload_id = ? AND w.recipient_user_id = ? AND w.recipient_enc_pub_digest_hex = ?`,
          uploadId,
          recipientUserId,
          recipientEncPubDigestHex,
        )
        .toArray()[0];
      return row === undefined ? null : stagedWrapOf(row, numberColumn(row, "epoch"));
    }),
  listStagedWraps: (upload) =>
    Effect.sync(() =>
      sql
        .exec(
          `SELECT ${STAGED_WRAP_COLUMNS} FROM wrap_upload_wraps WHERE upload_id = ?
           ORDER BY recipient_user_id, recipient_enc_pub_digest_hex`,
          upload.uploadId,
        )
        .toArray()
        .map((row) => stagedWrapOf(row, upload.epoch)),
    ),
  replaceWrapUpload: (upload, nowMs) => {
    const previous = sql
      .exec("SELECT upload_id FROM wrap_uploads WHERE owner_user_id = ?", upload.ownerUserId)
      .toArray();
    for (const row of previous) {
      deleteUploadRows(sql, stringColumn(row, "upload_id"));
    }
    sql.exec(
      `INSERT INTO wrap_uploads (upload_id, owner_user_id, environment_id, epoch, signer_key_fingerprint, created_at, expires_at)
       VALUES (?, ?, ?, ?, NULL, ?, ?)`,
      upload.uploadId,
      upload.ownerUserId,
      upload.environmentId,
      upload.epoch,
      nowMs,
      upload.expiresAtMs,
    );
  },
  setWrapUploadSigner: (uploadId, signer) => {
    sql.exec(
      "UPDATE wrap_uploads SET signer_key_fingerprint = ? WHERE upload_id = ?",
      signer,
      uploadId,
    );
  },
  insertStagedWrap: (uploadId, wrap, stagedBytes) => {
    sql.exec(
      `INSERT INTO wrap_upload_wraps (upload_id, ${STAGED_WRAP_COLUMNS}, staged_bytes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      uploadId,
      wrap.recipientClass,
      wrap.recipientUserId,
      wrap.recipientEncPubDigestHex,
      wrap.suite,
      wrap.encHex,
      wrap.ciphertextHex,
      wrap.signatureHex,
      stagedBytes,
    );
  },
  deleteWrapUpload: (uploadId) => {
    deleteUploadRows(sql, uploadId);
  },
});
