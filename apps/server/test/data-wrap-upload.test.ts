import { testUserId } from "@maruhi/crypto/test-support";
import { addMemberOp, wrapDekTo } from "@maruhi/test-kit";
import { describe, expect, it } from "vite-plus/test";

import { MAX_DEK_WRAPS_PER_UPLOAD, MAX_STAGED_WRAP_BYTES_PER_PROJECT } from "../src/policy.ts";
import { identityOf } from "./support/data-crypto.ts";
import {
  ALL_MEMBERS,
  appendOperation,
  commitWrapUpload,
  createEnvironmentOk,
  deleteEnvironmentRequest,
  MEMBER,
  OWNER,
  projectId,
  READER,
  requestJson,
  rotateCompositeBody,
  rotateEnvironmentComposite,
  seedMemberToken,
  stagedUploadIdOf,
  stageWrapUpload,
  STRANGER,
  UNKNOWN_UPLOAD_ID,
} from "./support/data-fixture.ts";
import { ENV, fixture, registerDataScenario, token, wrapsFor } from "./support/data-scenario.ts";
import { queryProjectDo } from "./support/project-do.ts";

registerDataScenario();

const uploadsPath = (environmentId = ENV): string => `/environments/${environmentId}/wrap-uploads`;

const partsPath = (uploadId: string, environmentId = ENV): string =>
  `${uploadsPath(environmentId)}/${uploadId}/parts`;

async function openUpload(userId: string, epoch: number, environmentId = ENV): Promise<string> {
  const opened = await requestJson("POST", uploadsPath(environmentId), token(userId), { epoch });
  expect(opened.status).toBe(200);
  const body = (await opened.json()) as { uploadId: string; expiresAtMs: number };
  expect(body.uploadId).toMatch(/^[0-9a-f]{32}$/);
  return body.uploadId;
}

async function reasonOf(response: Response): Promise<string> {
  return ((await response.json()) as { reason: string }).reason;
}

async function stagedUploadCount(): Promise<unknown> {
  const rows = await queryProjectDo(projectId, "SELECT COUNT(*) AS n FROM wrap_uploads");
  return rows[0]?.["n"];
}

describe("opening a wrap upload (§12-12)", () => {
  it("answers a fresh id for a live environment's next epoch and refuses other targets", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    await openUpload(MEMBER, 2);
    await openUpload(MEMBER, 1);

    const beyond = await requestJson("POST", uploadsPath(), token(MEMBER), { epoch: 3 });
    expect(beyond.status).toBe(422);
    expect(await reasonOf(beyond)).toBe("epoch-out-of-range");

    const byReader = await requestJson("POST", uploadsPath(), token(READER), { epoch: 2 });
    expect(byReader.status).toBe(403);
    expect(await reasonOf(byReader)).toBe("insufficient-role");

    const byStranger = await requestJson("POST", uploadsPath(), token(STRANGER), { epoch: 2 });
    expect(byStranger.status).toBe(404);

    await openUpload(OWNER, 1, "env-app-0009");
    const newBeyond = await requestJson("POST", uploadsPath("env-app-0009"), token(OWNER), {
      epoch: 2,
    });
    expect(newBeyond.status).toBe(422);
    expect(await reasonOf(newBeyond)).toBe("epoch-out-of-range");
  });

  it("answers a chain-deleted environment with 404 and drops its uploads with the deletion", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    await openUpload(MEMBER, 2);
    expect(await stagedUploadCount()).toBe(1);
    expect((await deleteEnvironmentRequest(fixture, ENV, OWNER)).status).toBe(204);
    expect(await stagedUploadCount()).toBe(0);
    const reopened = await requestJson("POST", uploadsPath(), token(MEMBER), { epoch: 2 });
    expect(reopened.status).toBe(404);
  });

  it("keeps one open upload per person: opening again replaces the earlier one", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const first = await openUpload(MEMBER, 2);
    const second = await openUpload(MEMBER, 2);
    expect(second).not.toBe(first);
    const stale = await requestJson("POST", partsPath(first), token(MEMBER), {
      deks: await wrapsFor(ENV, ALL_MEMBERS, 2, MEMBER),
    });
    expect(stale.status).toBe(404);
    expect(await stagedUploadCount()).toBe(1);
  });
});

describe("staging parts (§12-12)", () => {
  it("answers an unknown, foreign or other-environment upload as unknown (404)", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    await createEnvironmentOk(fixture, "env-app-0002", "Staging");
    const uploadId = await openUpload(MEMBER, 2);
    const deks = await wrapsFor(ENV, ALL_MEMBERS, 2, OWNER);
    for (const [path, userId] of [
      [partsPath(UNKNOWN_UPLOAD_ID), MEMBER],
      [partsPath(uploadId), OWNER],
      [partsPath(uploadId, "env-app-0002"), MEMBER],
    ] as const) {
      const response = await requestJson("POST", path, token(userId), { deks });
      expect(response.status).toBe(404);
    }
  });

  it("checks each part's recipients, epoch and signatures at acceptance", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const uploadId = await openUpload(MEMBER, 2);
    const [readerWrap] = await wrapsFor(ENV, [READER], 2, MEMBER);
    if (readerWrap === undefined) throw new Error("missing wrap");
    const strangerWrap = { ...readerWrap, recipientUserId: STRANGER };
    const notMember = await requestJson("POST", partsPath(uploadId), token(MEMBER), {
      deks: [strangerWrap],
    });
    expect(notMember.status).toBe(422);
    expect(await reasonOf(notMember)).toBe("recipient-not-member");

    const otherEpoch = await requestJson("POST", partsPath(uploadId), token(MEMBER), {
      deks: await wrapsFor(ENV, [OWNER], 1, MEMBER),
    });
    expect(otherEpoch.status).toBe(422);
    expect(await reasonOf(otherEpoch)).toBe("epoch-out-of-range");

    const foreignSigner = await requestJson("POST", partsPath(uploadId), token(MEMBER), {
      deks: await wrapsFor(ENV, [OWNER], 2, OWNER),
    });
    expect(foreignSigner.status).toBe(422);
    expect(await reasonOf(foreignSigner)).toBe("signature-invalid");

    const rows = await queryProjectDo(projectId, "SELECT 1 FROM wrap_upload_wraps");
    expect(rows.length).toBe(0);
  });

  it("accepts a byte-identical re-send once and refuses different bytes for a staged slot", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const uploadId = await openUpload(MEMBER, 2);
    const deks = await wrapsFor(ENV, [OWNER, MEMBER], 2, MEMBER);
    const first = await requestJson("POST", partsPath(uploadId), token(MEMBER), { deks });
    expect(first.status).toBe(200);
    expect(((await first.json()) as { wrapCount: number }).wrapCount).toBe(2);
    const again = await requestJson("POST", partsPath(uploadId), token(MEMBER), { deks });
    expect(again.status).toBe(200);
    expect(((await again.json()) as { wrapCount: number }).wrapCount).toBe(2);

    const rewrapped = await requestJson("POST", partsPath(uploadId), token(MEMBER), {
      deks: await wrapsFor(ENV, [OWNER], 2, MEMBER),
    });
    expect(rewrapped.status).toBe(422);
    expect(await reasonOf(rewrapped)).toBe("duplicate-recipient");
  });

  it("caps the wraps of one upload and the staged bytes of the project (422 §12-8)", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const uploadId = await openUpload(MEMBER, 2);
    await queryProjectDo(
      projectId,
      `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?)
       INSERT INTO wrap_upload_wraps
         (upload_id, recipient_class, recipient_user_id, recipient_enc_pub_digest_hex, suite, enc_hex,
          ciphertext_hex, signature_hex, staged_bytes)
       SELECT ?, 'member', 'u-seed-' || n, '', 'maruhi/v2', '', '', '', 0 FROM seq`,
      MAX_DEK_WRAPS_PER_UPLOAD,
      uploadId,
    );
    const deks = await wrapsFor(ENV, [OWNER], 2, MEMBER);
    const full = await requestJson("POST", partsPath(uploadId), token(MEMBER), { deks });
    expect(full.status).toBe(422);
    await expect(full.json()).resolves.toMatchObject({
      resource: "dek-wraps-per-upload",
      limit: MAX_DEK_WRAPS_PER_UPLOAD,
    });

    await queryProjectDo(
      projectId,
      "DELETE FROM wrap_upload_wraps WHERE upload_id = ? AND recipient_user_id <> 'u-seed-1'",
      uploadId,
    );
    await queryProjectDo(
      projectId,
      "UPDATE wrap_upload_wraps SET staged_bytes = ? WHERE upload_id = ?",
      MAX_STAGED_WRAP_BYTES_PER_PROJECT,
      uploadId,
    );
    const heavy = await requestJson("POST", partsPath(uploadId), token(MEMBER), { deks });
    expect(heavy.status).toBe(422);
    await expect(heavy.json()).resolves.toMatchObject({
      resource: "staged-wrap-bytes",
      limit: MAX_STAGED_WRAP_BYTES_PER_PROJECT,
    });
  });

  it("sweeps uploads that expired or whose owner fell below role member", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const expired = await openUpload(MEMBER, 2);
    await queryProjectDo(projectId, "UPDATE wrap_uploads SET expires_at = 0");
    const late = await requestJson("POST", partsPath(expired), token(MEMBER), {
      deks: await wrapsFor(ENV, ALL_MEMBERS, 2, MEMBER),
    });
    expect(late.status).toBe(404);

    await openUpload(MEMBER, 2);
    await appendOperation(fixture, OWNER, {
      op: "change_role",
      payload: {
        targetUserId: MEMBER,
        newRole: "reader",
        scopeKind: "all",
        scopeEnvironmentIds: [],
      },
    });
    await openUpload(OWNER, 2);
    const owners = await queryProjectDo(projectId, "SELECT owner_user_id FROM wrap_uploads");
    expect(owners.map((row) => row["owner_user_id"])).toEqual([OWNER]);
  });
});

describe("committing a wrap upload (§12-12)", () => {
  it("consumes the upload in a composite and answers an unknown upload as upload-unknown", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const deks = await wrapsFor(ENV, ALL_MEMBERS, 2, MEMBER);
    const input = { environmentId: ENV, newEpoch: 2, deks, dekCommitmentHex: "ab".repeat(32) };
    const unknown = await requestJson("POST", `/environments/${ENV}/rotate`, token(MEMBER), {
      ...(await rotateCompositeBody(fixture, input)),
      wrapUploadId: UNKNOWN_UPLOAD_ID,
    });
    expect(unknown.status).toBe(422);
    expect(await reasonOf(unknown)).toBe("upload-unknown");

    const rotated = await rotateEnvironmentComposite(fixture, input);
    expect(rotated.status).toBe(200);
    expect(await stagedUploadCount()).toBe(0);
  });

  it("judges the standalone commit: no part, a registered epoch, then success with audit rows", async () => {
    const dek = await createEnvironmentOk(fixture, ENV, "App");
    const empty = await openUpload(MEMBER, 1);
    const noPart = await commitWrapUpload(token(MEMBER), ENV, empty);
    expect(noPart.status).toBe(422);
    expect(await reasonOf(noPart)).toBe("recipient-missing");

    const registered = await stagedUploadIdOf(
      await stageWrapUpload(token(MEMBER), ENV, 1, await wrapsFor(ENV, ALL_MEMBERS, 1, MEMBER)),
    );
    const occupied = await commitWrapUpload(token(MEMBER), ENV, registered);
    expect(occupied.status).toBe(409);

    const nextEpoch = await stagedUploadIdOf(
      await stageWrapUpload(token(MEMBER), ENV, 2, await wrapsFor(ENV, ALL_MEMBERS, 2, MEMBER)),
    );
    const ahead = await commitWrapUpload(token(MEMBER), ENV, nextEpoch);
    expect(ahead.status).toBe(422);
    expect(await reasonOf(ahead)).toBe("epoch-out-of-range");

    await queryProjectDo(projectId, "DELETE FROM dek_wraps WHERE environment_id = ?", ENV);
    const repair = await stagedUploadIdOf(
      await stageWrapUpload(
        token(MEMBER),
        ENV,
        1,
        await Promise.all(
          ALL_MEMBERS.map((recipientUserId) =>
            wrapDekTo({
              projectId,
              environmentId: ENV,
              epoch: 1,
              dek,
              recipient: identityOf(recipientUserId),
              signer: identityOf(MEMBER),
            }),
          ),
        ),
      ),
    );
    const auditsBefore = await queryProjectDo(
      projectId,
      "SELECT COUNT(*) AS n FROM audit_events WHERE event = 'dek.registered'",
    );
    const committed = await commitWrapUpload(token(MEMBER), ENV, repair);
    expect(committed.status).toBe(204);
    const wraps = await queryProjectDo(
      projectId,
      "SELECT recipient_user_id FROM dek_wraps WHERE environment_id = ? AND epoch = 1",
      ENV,
    );
    expect(wraps.length).toBe(ALL_MEMBERS.length);
    const auditsAfter = await queryProjectDo(
      projectId,
      "SELECT COUNT(*) AS n FROM audit_events WHERE event = 'dek.registered'",
    );
    expect(Number(auditsAfter[0]?.["n"]) - Number(auditsBefore[0]?.["n"])).toBe(ALL_MEMBERS.length);
    expect(await stagedUploadCount()).toBe(0);
    const twice = await commitWrapUpload(token(MEMBER), ENV, repair);
    expect(twice.status).toBe(404);
  });
});

describe("the re-judgment at commit (§12-12 — the chain state at the commit)", () => {
  async function stagedRotation(): Promise<{ uploadId: string; dekCommitmentHex: string }> {
    await createEnvironmentOk(fixture, ENV, "App");
    const uploadId = await stagedUploadIdOf(
      await stageWrapUpload(token(MEMBER), ENV, 2, await wrapsFor(ENV, ALL_MEMBERS, 2, MEMBER)),
    );
    return { uploadId, dekCommitmentHex: "ab".repeat(32) };
  }

  async function rotateWith(uploadId: string, dekCommitmentHex: string): Promise<Response> {
    const body = await rotateCompositeBody(fixture, {
      environmentId: ENV,
      newEpoch: 2,
      deks: [],
      dekCommitmentHex,
    });
    return requestJson("POST", `/environments/${ENV}/rotate`, token(MEMBER), {
      ...body,
      wrapUploadId: uploadId,
    });
  }

  it("refuses a staged recipient removed before the composite and keeps the upload", async () => {
    const { uploadId, dekCommitmentHex } = await stagedRotation();
    await appendOperation(fixture, OWNER, {
      op: "remove_member",
      payload: { targetUserId: READER },
    });
    const response = await rotateWith(uploadId, dekCommitmentHex);
    expect(response.status).toBe(422);
    expect(await reasonOf(response)).toBe("recipient-not-member");
    expect(await stagedUploadCount()).toBe(1);
  });

  it("re-verifies every staged signature at the composite", async () => {
    const { uploadId, dekCommitmentHex } = await stagedRotation();
    await queryProjectDo(
      projectId,
      "UPDATE wrap_upload_wraps SET signature_hex = ? WHERE recipient_user_id = ?",
      "00".repeat(64),
      READER,
    );
    const response = await rotateWith(uploadId, dekCommitmentHex);
    expect(response.status).toBe(422);
    expect(await reasonOf(response)).toBe("signature-invalid");
  });

  it("keeps the upload through a head conflict and accepts it on the retry", async () => {
    const { uploadId, dekCommitmentHex } = await stagedRotation();
    const stale = await requestJson("POST", `/environments/${ENV}/rotate`, token(MEMBER), {
      ...(await rotateCompositeBody(fixture, {
        environmentId: ENV,
        newEpoch: 2,
        deks: [],
        dekCommitmentHex,
        parentHeadHashHex: "00".repeat(32),
      })),
      wrapUploadId: uploadId,
    });
    expect(stale.status).toBe(409);
    expect(await stagedUploadCount()).toBe(1);
    const accepted = await rotateWith(uploadId, dekCommitmentHex);
    expect(accepted.status).toBe(200);
    expect(await stagedUploadCount()).toBe(0);
  });

  it("refuses a staged recipient removed before the standalone commit", async () => {
    const dek = await createEnvironmentOk(fixture, ENV, "App");
    await queryProjectDo(projectId, "DELETE FROM dek_wraps WHERE environment_id = ?", ENV);
    const uploadId = await stagedUploadIdOf(
      await stageWrapUpload(
        token(MEMBER),
        ENV,
        1,
        await Promise.all(
          ALL_MEMBERS.map((recipientUserId) =>
            wrapDekTo({
              projectId,
              environmentId: ENV,
              epoch: 1,
              dek,
              recipient: identityOf(recipientUserId),
              signer: identityOf(MEMBER),
            }),
          ),
        ),
      ),
    );
    await appendOperation(fixture, OWNER, {
      op: "remove_member",
      payload: { targetUserId: READER },
    });
    const response = await commitWrapUpload(token(MEMBER), ENV, uploadId);
    expect(response.status).toBe(422);
    expect(await reasonOf(response)).toBe("recipient-not-member");
  });
});

describe("scope at the open (§12-12)", () => {
  it("refuses an environment outside the person's scope and a creation without scope all", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    await createEnvironmentOk(fixture, "env-other-0002", "Other");
    const listed = testUserId("user-devmember-0010");
    await seedMemberToken(fixture, listed, 9010);
    await appendOperation(fixture, OWNER, addMemberOp(identityOf(listed), "member", [ENV]));
    await openUpload(listed, 2);
    for (const environmentId of ["env-other-0002", "env-new-0003"]) {
      const response = await requestJson("POST", uploadsPath(environmentId), token(listed), {
        epoch: 1,
      });
      expect(response.status).toBe(403);
    }
  });
});
