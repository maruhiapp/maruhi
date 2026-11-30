import {
  auditGroup,
  deksGroup,
  DekWrapExistsError,
  environmentsGroup,
  exportGroup,
  mirrorGroup,
  membershipGroup,
  rotationGroup,
  schemaPolicyGroup,
  variablesGroup,
} from "@maruhi/api-schema";
import { generateDek, verifyChain } from "@maruhi/crypto";
import {
  addDeviceOp,
  addMemberOp,
  approveOp,
  buildChain,
  generateIdentity,
  genesisOp,
  grantServerOp,
  innerOf,
  proposeOp,
  removeMemberOp,
  setApprovalPolicyOp,
  signEntryAt,
  testEnvironmentId,
  testProjectId,
  testVariableId,
} from "@maruhi/test-kit";
import { Cause, Effect, Exit } from "effect";
import type { HttpApiEndpoint } from "effect/http-api";
import { describe, expect, it } from "vite-plus/test";

import type { DataRejection } from "../src/data.package/index.ts";
import { dataRejectionError, unwrapDataOutcome } from "../src/data.package/index.ts";
import { checkWrapRequestCount } from "../src/dek-wraps.ts";
import {
  MAX_ACTIVE_ENVIRONMENTS,
  MAX_ACTIVE_VARIABLES_PER_ENVIRONMENT,
  MAX_DEK_WRAPS_PER_REQUEST,
  MAX_ENVIRONMENT_ROWS,
  MAX_PROJECT_DEK_WRAP_ROWS,
  MAX_RECIPIENT_KEYS_PER_PROJECT,
  MAX_REQUEST_BODY_BYTES,
  MAX_VARIABLE_ROWS_PER_ENVIRONMENT,
} from "../src/policy.ts";
import { currentRecipientKeys, recipientKeyGrowth } from "../src/programs/programs-chain.ts";
import { recipientKeysExceeded, wrapRowsExceeded } from "../src/quotas.ts";
import { identityOf, vectorKeyOf, wrapDekForAll } from "./support/data-crypto.ts";
import {
  ALL_MEMBERS,
  createEnvironmentOk,
  createEnvironmentStatement,
  createEnvironmentWith,
  MEMBER,
  OWNER,
  projectId,
  READER,
  requestJson,
  rotateEnvironmentComposite,
  STRANGER,
} from "./support/data-fixture.ts";
import {
  aadFor,
  createVariableOk,
  ENV,
  fakePayload,
  fixture,
  registerDataScenario,
  token,
  unsignedManifest,
  unsignedPayload,
  unsignedVariableStatement,
  VAR,
  variableStatementFor,
  wrapsFor,
} from "./support/data-scenario.ts";
import { queryProjectDo } from "./support/project-do.ts";

registerDataScenario();

describe("suite persistence and the wire (§12-2 / CRYPTO_SPEC §2 design principle 4)", () => {
  it("stores the suite on versions and wraps and returns it on every distribution path", async () => {
    const dek = await createEnvironmentOk(fixture, ENV, "App");
    await createVariableOk(dek, VAR, "DATABASE_URL", "postgres://alpha");
    const versionRows = await queryProjectDo(
      projectId,
      "SELECT suite FROM variable_versions WHERE environment_id = ?",
      ENV,
    );
    expect(versionRows.map((row) => row["suite"])).toEqual(["maruhi/v2"]);
    const wrapRows = await queryProjectDo(
      projectId,
      "SELECT DISTINCT suite FROM dek_wraps WHERE environment_id = ?",
      ENV,
    );
    expect(wrapRows.map((row) => row["suite"])).toEqual(["maruhi/v2"]);

    const pull = await requestJson("GET", `/environments/${ENV}/pull`, token(READER));
    expect(pull.status).toBe(200);
    const body = (await pull.json()) as {
      variables: { value: { suite: string } }[];
      deks: { suite: string }[];
    };
    expect(body.variables[0]?.value.suite).toBe("maruhi/v2");
    expect(body.deks[0]?.suite).toBe("maruhi/v2");
    const mine = await requestJson("GET", `/environments/${ENV}/deks`, token(READER));
    const mineBody = (await mine.json()) as { deks: { suite: string }[] };
    expect(mineBody.deks[0]?.suite).toBe("maruhi/v2");
  });

  it("rejects wraps without a suite or with an unpinned suite (400 Schema)", async () => {
    const base = await wrapsFor(ENV, ALL_MEMBERS);
    const stripped = base.map(({ suite: _suite, ...rest }) => rest);
    const { entry } = await signEntryAt({
      seq: fixture.head.seq + 1,
      prevHashHex: fixture.head.hashHex,
      actor: identityOf(OWNER),
      operation: {
        op: "create_environment",
        payload: { environmentId: testEnvironmentId(ENV), dekCommitmentHex: "ab".repeat(32) },
      },
    });
    const compositeBase = {
      parentHeadHashHex: fixture.head.hashHex,
      entry,
      statement: await createEnvironmentStatement({
        authorUserId: OWNER,
        environmentId: ENV,
        name: "App",
        head: fixture.head,
      }),
    };
    const missing = await requestJson("POST", "/environments", token(OWNER), {
      ...compositeBase,
      deks: stripped,
    });
    expect(missing.status).toBe(400);
    const wrong = await requestJson("POST", "/environments", token(OWNER), {
      ...compositeBase,
      deks: base.map((wrap) => ({ ...wrap, suite: "maruhi/v3" })),
    });
    expect(wrong.status).toBe(400);
  });
});

describe("quantity policy (the rest of §12-8: environment / variable / wrap counts)", () => {
  it("caps active environments (422 environments)", async () => {
    await queryProjectDo(
      projectId,
      `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?)
       INSERT INTO environments (environment_id, name, latest_meta_version, created_at, deleted_at)
       SELECT 'env-seed-' || n, 'seed-' || n, 1, 0, NULL FROM seq`,
      MAX_ACTIVE_ENVIRONMENTS,
    );
    const response = await createEnvironmentWith(fixture, ENV, "App", []);
    expect(response.status).toBe(422);
    await expect(response.json()).resolves.toMatchObject({
      resource: "environments",
      limit: MAX_ACTIVE_ENVIRONMENTS,
    });
  });

  it("caps environment rows including tombstones (422 environment-rows)", async () => {
    await queryProjectDo(
      projectId,
      `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?)
       INSERT INTO environments (environment_id, name, latest_meta_version, created_at, deleted_at)
       SELECT 'env-seed-' || n, 'seed-' || n, 1, 0, 1 FROM seq`,
      MAX_ENVIRONMENT_ROWS,
    );
    const response = await createEnvironmentWith(fixture, ENV, "App", []);
    expect(response.status).toBe(422);
    await expect(response.json()).resolves.toMatchObject({
      resource: "environment-rows",
      limit: MAX_ENVIRONMENT_ROWS,
    });
  });

  it("caps active variables per environment (422 variables)", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    await queryProjectDo(
      projectId,
      `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?)
       INSERT INTO variables (environment_id, variable_id, name, latest_meta_version, latest_version, created_at, deleted_at)
       SELECT ?, 'var-seed-' || n, 'SEED_' || n, 1, 1, 0, NULL FROM seq`,
      MAX_ACTIVE_VARIABLES_PER_ENVIRONMENT,
      ENV,
    );
    const response = await requestJson("POST", `/environments/${ENV}/variables`, token(MEMBER), {
      statement: await variableStatementFor(MEMBER, VAR, "DATABASE_URL"),
      value: await fakePayload(MEMBER, aadFor(1, 1)),
      manifest: unsignedManifest(),
    });
    expect(response.status).toBe(422);
    await expect(response.json()).resolves.toMatchObject({
      resource: "variables",
      limit: MAX_ACTIVE_VARIABLES_PER_ENVIRONMENT,
    });
  });

  it("caps variable rows including tombstones (422 variable-rows)", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    await queryProjectDo(
      projectId,
      `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?)
       INSERT INTO variables (environment_id, variable_id, name, latest_meta_version, latest_version, created_at, deleted_at)
       SELECT ?, 'var-seed-' || n, 'SEED_' || n, 1, 1, 0, 1 FROM seq`,
      MAX_VARIABLE_ROWS_PER_ENVIRONMENT,
      ENV,
    );
    const response = await requestJson("POST", `/environments/${ENV}/variables`, token(MEMBER), {
      statement: await variableStatementFor(MEMBER, VAR, "DATABASE_URL"),
      value: await fakePayload(MEMBER, aadFor(1, 1)),
      manifest: unsignedManifest(),
    });
    expect(response.status).toBe(422);
    await expect(response.json()).resolves.toMatchObject({
      resource: "variable-rows",
      limit: MAX_VARIABLE_ROWS_PER_ENVIRONMENT,
    });
  });

  it("caps DEK wraps per request (422 dek-wraps-per-request; one over the cap still fits the body cap)", async () => {
    expect(checkWrapRequestCount(MAX_DEK_WRAPS_PER_REQUEST)).toBeNull();
    expect(checkWrapRequestCount(MAX_DEK_WRAPS_PER_REQUEST + 1)).toEqual({
      kind: "limit-exceeded",
      resource: "dek-wraps-per-request",
      limit: MAX_DEK_WRAPS_PER_REQUEST,
    });
    await createEnvironmentOk(fixture, ENV, "App");
    const deks = Array.from({ length: MAX_DEK_WRAPS_PER_REQUEST + 1 }, (_v, index) => ({
      suite: "maruhi/v2",
      epoch: 1,
      recipientClass: "member" as const,
      recipientUserId: `u${index}`.padEnd(26, "0"),
      recipientEncPubDigestHex: "ab".repeat(32),
      encHex: "cd".repeat(1120),
      ciphertextHex: "ef".repeat(48),
      signatureHex: "00".repeat(64),
    }));
    const body = JSON.stringify({ deks });
    expect(body.length).toBeLessThan(MAX_REQUEST_BODY_BYTES);
    const response = await requestJson("POST", `/environments/${ENV}/deks`, token(MEMBER), {
      deks,
    });
    expect(response.status).toBe(422);
    await expect(response.json()).resolves.toMatchObject({
      resource: "dek-wraps-per-request",
      limit: MAX_DEK_WRAPS_PER_REQUEST,
    });
  });

  it("caps current device and server keys per project, and wraps per request at the same number (§12-8)", async () => {
    expect(MAX_DEK_WRAPS_PER_REQUEST).toBe(MAX_RECIPIENT_KEYS_PER_PROJECT);
    expect(recipientKeysExceeded(MAX_RECIPIENT_KEYS_PER_PROJECT - 1, 1)).toBe(false);
    expect(recipientKeysExceeded(MAX_RECIPIENT_KEYS_PER_PROJECT, 1)).toBe(true);
    expect(recipientKeysExceeded(MAX_RECIPIENT_KEYS_PER_PROJECT, 0)).toBe(false);
    const grant = await grantServerOp([]);
    const built = await buildChain([
      { actor: identityOf(OWNER), operation: genesisOp(identityOf(OWNER)) },
      { actor: identityOf(OWNER), operation: addMemberOp(identityOf(MEMBER), "member") },
      { actor: identityOf(OWNER), operation: grant },
    ]);
    const verified = await verifyChain(built.entries);
    if (!verified.ok) throw new Error("the fixture chain does not verify");
    const state = verified.value;
    expect(currentRecipientKeys(state)).toBe(3);
    expect(recipientKeyGrowth(addMemberOp(identityOf(READER), "reader"), state)).toBe(1);
    expect(recipientKeyGrowth(addDeviceOp(identityOf(READER), "member"), state)).toBe(1);
    expect(recipientKeyGrowth(await grantServerOp([]), state)).toBe(1);
    expect(recipientKeyGrowth(grant, state)).toBe(0);
    expect(recipientKeyGrowth(removeMemberOp(identityOf(MEMBER)), state)).toBe(0);
    expect(
      recipientKeyGrowth(proposeOp(innerOf(addMemberOp(identityOf(READER), "reader"))), state),
    ).toBe(0);
    expect(recipientKeyGrowth(approveOp("00".repeat(32)), state)).toBe(0);
  });

  it("counts an approve of a pending add_member as one recipient key", async () => {
    const newcomer = await generateIdentity("user-newcomer-0010");
    const built = await buildChain([
      { actor: identityOf(OWNER), operation: genesisOp(identityOf(OWNER)) },
      { actor: identityOf(OWNER), operation: addMemberOp(identityOf(MEMBER), "owner") },
      { actor: identityOf(OWNER), operation: setApprovalPolicyOp(["add_member"], 2) },
      {
        actor: identityOf(OWNER),
        operation: proposeOp(innerOf(addMemberOp(newcomer, "reader"))),
      },
    ]);
    const verified = await verifyChain(built.entries);
    if (!verified.ok) throw new Error("the fixture chain does not verify");
    const proposalHashHex = built.hashes[3];
    if (proposalHashHex === undefined) throw new Error("no proposal hash");
    expect(recipientKeyGrowth(approveOp(proposalHashHex), verified.value)).toBe(1);
  });

  it("caps cumulative dek-wrap rows across every insertion path (422 §12-8, unit + plumbing)", async () => {
    expect(wrapRowsExceeded(MAX_PROJECT_DEK_WRAP_ROWS, 1)).toBe(true);
    expect(wrapRowsExceeded(MAX_PROJECT_DEK_WRAP_ROWS - 3, 3)).toBe(false);

    const dek = await createEnvironmentOk(fixture, ENV, "App");
    await queryProjectDo(
      projectId,
      `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?)
       INSERT INTO dek_wraps
         (environment_id, epoch, recipient_user_id, suite, recipient_enc_pub_digest_hex, enc_hex, ciphertext_hex,
          signature_hex, signer_user_id, signer_key_fingerprint, created_at)
       SELECT 'env-wrap-seed', n, 'u-seed', 'maruhi/v2', '', '', '', '', '', '', 0 FROM seq`,
      MAX_PROJECT_DEK_WRAP_ROWS - 3,
    );

    const headBefore = fixture.head;
    const rotation = await rotateEnvironmentComposite(fixture, {
      environmentId: ENV,
      newEpoch: 2,
      deks: await wrapDekForAll({
        projectId,
        environmentId: ENV,
        epoch: 2,
        dek: generateDek(),
        recipientUserIds: ALL_MEMBERS,
        signerUserId: MEMBER,
      }),
      dekCommitmentHex: "ab".repeat(32),
    });
    expect(rotation.status).toBe(422);
    await expect(rotation.json()).resolves.toMatchObject({
      resource: "dek-wrap-rows",
      limit: MAX_PROJECT_DEK_WRAP_ROWS,
    });
    const chain = await requestJson("GET", "/chain", token(READER));
    expect(((await chain.json()) as { headSeq: number }).headSeq).toBe(headBefore.seq);

    const created = await createEnvironmentWith(
      fixture,
      "env-wrap-limit",
      "Limit",
      await wrapsFor("env-wrap-limit", ALL_MEMBERS),
    );
    expect(created.status).toBe(422);
    await expect(created.json()).resolves.toMatchObject({
      resource: "dek-wrap-rows",
      limit: MAX_PROJECT_DEK_WRAP_ROWS,
    });

    const removedOne = await requestJson("DELETE", `/environments/${ENV}/deks`, token(OWNER), {
      wraps: ALL_MEMBERS.map((recipientUserId) => ({
        epoch: 1,
        recipientClass: "member" as const,
        recipientUserId,
        recipientEncPubDigestHex: vectorKeyOf(recipientUserId).enc_pub_digest_hex,
      })),
    });
    expect(removedOne.status).toBe(204);
    await queryProjectDo(
      projectId,
      `INSERT INTO dek_wraps
         (environment_id, epoch, recipient_user_id, suite, recipient_enc_pub_digest_hex, enc_hex, ciphertext_hex,
          signature_hex, signer_user_id, signer_key_fingerprint, created_at)
       VALUES ('env-wrap-seed', 0, 'u-seed-extra', 'maruhi/v2', '', '', '', '', '', '', 0)`,
    );
    const complete = await wrapDekForAll({
      projectId,
      environmentId: ENV,
      epoch: 1,
      dek,
      recipientUserIds: ALL_MEMBERS,
      signerUserId: MEMBER,
    });
    const reRegistered = await requestJson("POST", `/environments/${ENV}/deks`, token(MEMBER), {
      deks: complete,
    });
    expect(reRegistered.status).toBe(422);
    await expect(reRegistered.json()).resolves.toMatchObject({
      resource: "dek-wrap-rows",
      limit: MAX_PROJECT_DEK_WRAP_ROWS,
    });

    await queryProjectDo(
      projectId,
      "DELETE FROM dek_wraps WHERE recipient_user_id = 'u-seed-extra'",
    );
    const retried = await requestJson("POST", `/environments/${ENV}/deks`, token(MEMBER), {
      deks: complete,
    });
    expect(retried.status).toBe(204);
  });
});

describe("judgment order and the Schema boundary (§12-3 / §12-2)", () => {
  it("the AAD self-consistency check (422) precedes existence hiding (404) (the §12-3 exception provision)", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    const mismatch = await requestJson(
      "POST",
      `/environments/${ENV}/variables/${VAR}/versions`,
      token(STRANGER),
      { value: unsignedPayload(aadFor(1, 2, { variableId: "var-other" })) },
    );
    expect(mismatch.status).toBe(422);
    const consistent = await requestJson(
      "POST",
      `/environments/${ENV}/variables/${VAR}/versions`,
      token(STRANGER),
      { value: unsignedPayload(aadFor(1, 2)) },
    );
    expect(consistent.status).toBe(404);
  });

  it("rejects a malformed composite parentHeadHashHex with 400 (Schema)", async () => {
    const { entry } = await signEntryAt({
      seq: fixture.head.seq + 1,
      prevHashHex: fixture.head.hashHex,
      actor: identityOf(OWNER),
      operation: {
        op: "create_environment",
        payload: {
          environmentId: testEnvironmentId("env-head-form"),
          dekCommitmentHex: "ab".repeat(32),
        },
      },
    });
    for (const bad of ["ab".repeat(31), "AB".repeat(32), "not-hex"]) {
      const response = await requestJson("POST", "/environments", token(OWNER), {
        parentHeadHashHex: bad,
        entry,
        statement: {
          suite: "maruhi/v2",
          environmentId: "env-head-form",
          name: "HeadForm",
          status: "active",
          metaVersion: 1,
          prevMetaSigHashHex: "",
          chainHeadHashHex: fixture.head.hashHex,
          chainHeadSeq: fixture.head.seq,
          signatureHex: "00".repeat(64),
        },
        deks: [],
      });
      expect(response.status).toBe(400);
    }
  });

  it("rejects malformed ids and payloads with 400 (Schema)", async () => {
    await createEnvironmentOk(fixture, ENV, "App");
    for (const badId of ["-bad", "a".repeat(65)]) {
      const response = await requestJson("GET", `/environments/${badId}/pull`, token(READER));
      expect(response.status).toBe(400);
    }
    for (const badId of ["-bad", "a".repeat(65), "my env/💥"]) {
      const { entry } = await signEntryAt({
        seq: fixture.head.seq + 1,
        prevHashHex: fixture.head.hashHex,
        actor: identityOf(OWNER),
        operation: {
          op: "create_environment",
          payload: { environmentId: testEnvironmentId(badId), dekCommitmentHex: "ab".repeat(32) },
        },
      });
      const response = await requestJson("POST", "/environments", token(OWNER), {
        parentHeadHashHex: fixture.head.hashHex,
        entry,
        statement: {
          suite: "maruhi/v2",
          environmentId: badId,
          name: `Bad-${badId.length}`,
          status: "active",
          metaVersion: 1,
          prevMetaSigHashHex: "",
          chainHeadHashHex: fixture.head.hashHex,
          chainHeadSeq: fixture.head.seq,
          signatureHex: "00".repeat(64),
        },
        deks: [],
      });
      expect(response.status).toBe(400);
    }
    const base = unsignedPayload(aadFor(1, 1));
    const badPayloads = [
      { ...base, suite: "maruhi/v3" },
      { ...base, nonceHex: "AB".repeat(12) },
      { ...base, ciphertextHex: "ab".repeat(15) },
      { ...base, signatureHex: "AB".repeat(64) },
      { ...base, signatureHex: "ab".repeat(63) },
      { ...base, prevValueSigHashHex: "ab".repeat(31) },
      { ...base, chainHeadHashHex: "ab".repeat(31) },
      { ...base, chainHeadSeq: 0 },
    ];
    for (const value of badPayloads) {
      const response = await requestJson("POST", `/environments/${ENV}/variables`, token(MEMBER), {
        statement: unsignedVariableStatement(VAR, "DATABASE_URL"),
        value,
        manifest: unsignedManifest(),
      });
      expect(response.status).toBe(400);
    }
  });
});

const rejectedOutcome = (rejection: DataRejection) => ({ kind: "rejected", rejection }) as const;

const declaredTagsOf = (endpoint: HttpApiEndpoint.Top): ReadonlySet<string> =>
  new Set(
    Array.from(endpoint.error, (schema) => {
      const identifier = (schema.ast.annotations as Record<string, unknown> | undefined)?.[
        "identifier"
      ];
      if (typeof identifier !== "string") {
        throw new Error(
          "declared error schema without a string identifier annotation — " +
            "re-verify the error-contract derivation (Schema.is / endpoint.error) " +
            "against the new effect version",
        );
      }
      return identifier;
    }),
  );

describe("deriving the error contract from declarations (data-http.ts unwrapDataOutcome)", () => {
  it("dek-wrap-exists is returned as a contract error of create / rotate (409 DekWrapExists)", () => {
    for (const endpoint of [
      environmentsGroup.endpoints.create,
      environmentsGroup.endpoints.rotate,
    ] as const) {
      const error = Effect.runSync(
        Effect.flip(
          unwrapDataOutcome(
            rejectedOutcome({
              kind: "dek-wrap-exists",
              epoch: 2,
              recipientUserId: READER,
              storedRecipientEncPubDigestHex: "ab".repeat(32),
            }),
            testProjectId(projectId),
            endpoint,
          ),
        ),
      );
      expect(error).toBeInstanceOf(DekWrapExistsError);
      expect(error).toMatchObject({
        epoch: 2,
        recipientUserId: READER,
        storedRecipientEncPubDigestHex: "ab".repeat(32),
      });
    }
  });

  it("an out-of-contract rejection stays a defect (500) (invariant violations never leak into typed errors)", () => {
    const exit = Effect.runSyncExit(
      unwrapDataOutcome(
        rejectedOutcome({ kind: "version-conflict", currentVersion: 3 }),
        testProjectId(projectId),
        variablesGroup.endpoints.pull,
      ),
    );
    expect(Exit.isFailure(exit) && Cause.hasDies(exit.cause)).toBe(true);
  });

  it("the §11-2 existence-hiding fold (not-member → 404 ProjectNotFound) is also within the declarations", () => {
    const error = Effect.runSync(
      Effect.flip(
        unwrapDataOutcome(
          rejectedOutcome({ kind: "not-member" }),
          testProjectId(projectId),
          variablesGroup.endpoints.pull,
        ),
      ),
    );
    expect(error).toMatchObject({ _tag: "ProjectNotFound", projectId });
  });

  const representativeRejections = {
    "not-initialized": { kind: "not-initialized" },
    "not-member": { kind: "not-member" },
    "insufficient-role": { kind: "insufficient-role" },
    "insufficient-scope": { kind: "insufficient-scope" },
    "environment-not-found": {
      kind: "environment-not-found",
      environmentId: testEnvironmentId("env-contract"),
    },
    "environment-conflict": {
      kind: "environment-conflict",
      environmentId: testEnvironmentId("env-contract"),
      reason: "duplicate-name",
    },
    "composite-required": { kind: "composite-required", op: "create_environment" },
    "device-limit": { kind: "device-limit", scope: "member", limit: 16 },
    "proposal-limit": { kind: "proposal-limit", reason: "pending-proposals", limit: 32 },
    "checkpoint-state-mismatch": {
      kind: "checkpoint-state-mismatch",
      reason: "values-digest-mismatch",
    },
    "chain-head-conflict": {
      kind: "chain-head-conflict",
      currentHeadSeq: 4,
      currentHeadHashHex: "ab".repeat(32),
    },
    "chain-entry-invalid": { kind: "chain-entry-invalid", seq: 2, reason: "bad-signature" },
    "chain-entry-too-large": { kind: "chain-entry-too-large", limitBytes: 1024 },
    "chain-capacity-exceeded": {
      kind: "chain-capacity-exceeded",
      maxEntries: 10,
      maxTotalBytes: 1024,
    },
    "payload-mismatch": { kind: "payload-mismatch", field: "environmentId" },
    "variable-not-found": {
      kind: "variable-not-found",
      variableId: testVariableId("var-contract"),
    },
    "variable-conflict": {
      kind: "variable-conflict",
      variableId: testVariableId("var-contract"),
      reason: "duplicate-name",
    },
    "version-conflict": { kind: "version-conflict", currentVersion: 3 },
    "epoch-conflict": { kind: "epoch-conflict", currentEpoch: 2 },
    "value-rejected": { kind: "value-rejected", reason: "signature-invalid" },
    "meta-rejected": { kind: "meta-rejected", reason: "signature-invalid" },
    "schema-policy-rejected": { kind: "schema-policy-rejected", reason: "schema-required" },
    "activation-required": {
      kind: "activation-required",
      variableId: testVariableId("var-contract"),
    },
    "description-rejected": { kind: "description-rejected", reason: "too-long" },
    "meta-version-conflict": { kind: "meta-version-conflict", currentMetaVersion: 2 },
    "manifest-rejected": { kind: "manifest-rejected", reason: "manifest-digest-mismatch" },
    "manifest-version-conflict": {
      kind: "manifest-version-conflict",
      currentManifestVersion: 2,
    },
    "name-not-nfc": { kind: "name-not-nfc" },
    "dek-wrap-rejected": { kind: "dek-wrap-rejected", reason: "duplicate-recipient" },
    "dek-wrap-exists": {
      kind: "dek-wrap-exists",
      epoch: 2,
      recipientUserId: READER,
      storedRecipientEncPubDigestHex: "ab".repeat(32),
    },
    "dek-wrap-not-found": { kind: "dek-wrap-not-found", epoch: 2, recipientUserId: READER },
    "rotation-flag-not-found": {
      kind: "rotation-flag-not-found",
      environmentId: testEnvironmentId("env-contract"),
      variableId: testVariableId("var-contract"),
    },
    "limit-exceeded": { kind: "limit-exceeded", resource: "variables", limit: 100 },
    "rotation-proposal-not-found": {
      kind: "rotation-proposal-not-found",
      proposalId: "00112233445566778899aabbccddeeff",
    },
    "rotation-proposal-rejected": { kind: "rotation-proposal-rejected", reason: "pending-limit" },
    "export-changed": { kind: "export-changed" },
    "export-rate-limited": { kind: "export-rate-limited", retryAfterSeconds: 60 },
    "mirror-read-only": { kind: "mirror-read-only" },
    "mirror-state": { kind: "mirror-state", reason: "not-mirror" },
    "mirror-sync-rejected": { kind: "mirror-sync-rejected", reason: "chain-invalid" },
    "attestation-rejected": { kind: "attestation-rejected", reason: "signature-invalid" },
    "attestation-regression": { kind: "attestation-regression", storedSeq: 5 },
    "attestation-rate-limited": { kind: "attestation-rate-limited", retryAfterSeconds: 60 },
    "audit-head-not-ready": { kind: "audit-head-not-ready" },
  } as const satisfies {
    readonly [K in DataRejection["kind"]]: Extract<DataRejection, { kind: K }>;
  };

  const expectedTagByKind = {
    "not-initialized": "ProjectNotFound",
    "not-member": "ProjectNotFound",
    "insufficient-role": "Forbidden",
    "insufficient-scope": "Forbidden",
    "environment-not-found": "EnvironmentNotFound",
    "environment-conflict": "EnvironmentConflict",
    "composite-required": "CompositeRequired",
    "device-limit": "DeviceLimit",
    "proposal-limit": "ProposalLimit",
    "checkpoint-state-mismatch": "CheckpointStateMismatch",
    "chain-head-conflict": "ChainHeadConflict",
    "chain-entry-invalid": "ChainEntryInvalid",
    "chain-entry-too-large": "ChainEntryTooLarge",
    "chain-capacity-exceeded": "ChainCapacityExceeded",
    "payload-mismatch": "PayloadMismatch",
    "variable-not-found": "VariableNotFound",
    "variable-conflict": "VariableConflict",
    "version-conflict": "VersionConflict",
    "epoch-conflict": "EpochConflict",
    "value-rejected": "ValueSignatureRejected",
    "meta-rejected": "MetaStatementRejected",
    "schema-policy-rejected": "SchemaPolicyRejected",
    "activation-required": "ActivationRequired",
    "description-rejected": "SchemaDescriptionRejected",
    "meta-version-conflict": "MetaVersionConflict",
    "manifest-rejected": "ManifestRejected",
    "manifest-version-conflict": "ManifestVersionConflict",
    "name-not-nfc": "NameNotNfc",
    "dek-wrap-rejected": "DekWrapRejected",
    "dek-wrap-exists": "DekWrapExists",
    "dek-wrap-not-found": "DekWrapNotFound",
    "rotation-flag-not-found": "RotationFlagNotFound",
    "limit-exceeded": "DataLimitExceeded",
    "rotation-proposal-not-found": "RotationProposalNotFound",
    "rotation-proposal-rejected": "RotationProposalRejected",
    "export-changed": "ExportChanged",
    "export-rate-limited": "ExportRateLimited",
    "mirror-read-only": "Forbidden",
    "mirror-state": "MirrorState",
    "mirror-sync-rejected": "MirrorSyncRejected",
    "attestation-rejected": "AttestationRejected",
    "attestation-regression": "AttestationRegression",
    "attestation-rate-limited": "AttestationRateLimited",
    "audit-head-not-ready": "AuditHeadNotReady",
  } as const satisfies Record<DataRejection["kind"], string>;

  const contractCases = Object.entries({
    membership: membershipGroup,
    environments: environmentsGroup,
    variables: variablesGroup,
    deks: deksGroup,
    rotation: rotationGroup,
    schemaPolicy: schemaPolicyGroup,
    audit: auditGroup,
    export: exportGroup,
    mirror: mirrorGroup,
  }).flatMap(([groupName, group]) =>
    Object.entries(group.endpoints).flatMap(([endpointName, endpoint]) =>
      Object.values(representativeRejections).map((rejection) => ({
        endpointLabel: `${groupName}.${endpointName}`,
        endpoint: endpoint as HttpApiEndpoint.Top,
        rejection: rejection as DataRejection,
      })),
    ),
  );

  const judgeContractCase = (contractCase: (typeof contractCases)[number]) => {
    const { endpoint, rejection, endpointLabel } = contractCase;
    const label = `${endpointLabel} ← ${rejection.kind}`;
    const exit = Effect.runSyncExit(
      unwrapDataOutcome(rejectedOutcome(rejection), testProjectId(projectId), endpoint),
    );
    const died = Exit.isFailure(exit) && Cause.hasDies(exit.cause);
    if (!died) {
      const failed = Effect.runSync(
        Effect.flip(
          unwrapDataOutcome(rejectedOutcome(rejection), testProjectId(projectId), endpoint),
        ),
      );
      expect(failed, label).toMatchObject({ _tag: expectedTagByKind[rejection.kind] });
    }
    return {
      observed: `${label}: ${died ? "die" : "fail"}`,
      expected: `${label}: ${declaredTagsOf(endpoint).has(expectedTagByKind[rejection.kind]) ? "fail" : "die"}`,
    };
  };

  it("the DataRejection → error-class mapping (rejectionErrors) follows the golden table", () => {
    for (const rejection of Object.values(representativeRejections)) {
      expect(dataRejectionError(rejection, testProjectId(projectId)), rejection.kind).toMatchObject(
        {
          _tag: expectedTagByKind[rejection.kind],
        },
      );
    }
  });

  it("the fail / die judgments of every data-plane endpoint × every rejection kind strictly match the declarations", () => {
    const results = contractCases.map(judgeContractCase);
    expect(results.map((result) => result.observed)).toEqual(
      results.map((result) => result.expected),
    );
    expect(new Set(contractCases.map((contractCase) => contractCase.endpointLabel)).size).toBe(38);
  });
});
