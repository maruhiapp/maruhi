import type { ChainState, MemberScope } from "@maruhi/crypto";
import { generateDek } from "@maruhi/crypto";
import { testKeyFingerprintHex, testUserId } from "@maruhi/crypto/test-support";
import { addMemberOp, testDekCommitmentHex, testEnvironmentId, wrapDekTo } from "@maruhi/test-kit";
import { describe, expect, it } from "vite-plus/test";

import { expectedWrapRecipientCount } from "../src/dek-wraps.ts";
import { identityOf, wrapDekForAll } from "./support/data-crypto.ts";
import {
  ALL_MEMBERS,
  appendOperation,
  createEnvironmentComposite,
  createEnvironmentOk,
  OWNER,
  projectId,
  requestJson,
  rotateEnvironmentComposite,
  seedMemberToken,
} from "./support/data-fixture.ts";
import { ENV, fixture, registerDataScenario, token } from "./support/data-scenario.ts";

registerDataScenario();

const DEV = testUserId("user-devmember-0010");
const NOBODY = testUserId("user-prodreader-0012");
const OTHER = "env-other-0002";

async function expectDekRejected(response: Response, reason: string): Promise<void> {
  expect(response.status).toBe(422);
  expect(((await response.json()) as { reason: string }).reason).toBe(reason);
}

async function setupListed(): Promise<{ envDek: Uint8Array; otherDek: Uint8Array }> {
  const envDek = await createEnvironmentOk(fixture, ENV, "App");
  const otherDek = await createEnvironmentOk(fixture, OTHER, "Other");
  await seedMemberToken(fixture, DEV, 9010);
  await appendOperation(fixture, OWNER, addMemberOp(identityOf(DEV), "member", [ENV]));
  return { envDek, otherDek };
}

describe("R(E) — the complete set (environment creation / rotate compound — §12-4)", () => {
  it("the complete set at environment creation is only members whose scope contains E: including a non-listed member is 422 scope-out-of-range, excluding them is 200", async () => {
    await setupListed();
    const withDev = generateDek();
    const overfull = await createEnvironmentComposite(fixture, {
      environmentId: "env-new-0003",
      name: "New",
      deks: await wrapDekForAll({
        projectId,
        environmentId: "env-new-0003",
        epoch: 1,
        dek: withDev,
        recipientUserIds: [...ALL_MEMBERS, DEV],
        signerUserId: OWNER,
      }),
      dekCommitmentHex: await testDekCommitmentHex(projectId, "env-new-0003", 1, withDev),
    });
    await expectDekRejected(overfull, "scope-out-of-range");
    const dek = generateDek();
    const exact = await createEnvironmentComposite(fixture, {
      environmentId: "env-new-0003",
      name: "New",
      deks: await wrapDekForAll({
        projectId,
        environmentId: "env-new-0003",
        epoch: 1,
        dek,
        recipientUserIds: ALL_MEMBERS,
        signerUserId: OWNER,
      }),
      dekCommitmentHex: await testDekCommitmentHex(projectId, "env-new-0003", 1, dek),
    });
    expect(exact.status).toBe(200);
  });

  it("the complete set of a rotate compound is R(E): omitting an in-scope member is 422 recipient-missing, including all is 200", async () => {
    await setupListed();
    const dek = generateDek();
    const missing = await rotateEnvironmentComposite(fixture, {
      environmentId: ENV,
      newEpoch: 2,
      deks: await wrapDekForAll({
        projectId,
        environmentId: ENV,
        epoch: 2,
        dek,
        recipientUserIds: ALL_MEMBERS,
        signerUserId: OWNER,
      }),
      dekCommitmentHex: await testDekCommitmentHex(projectId, ENV, 2, dek),
      actorUserId: OWNER,
    });
    await expectDekRejected(missing, "recipient-missing");
    const complete = await rotateEnvironmentComposite(fixture, {
      environmentId: ENV,
      newEpoch: 2,
      deks: await wrapDekForAll({
        projectId,
        environmentId: ENV,
        epoch: 2,
        dek,
        recipientUserIds: [...ALL_MEMBERS, DEV],
        signerUserId: OWNER,
      }),
      dekCommitmentHex: await testDekCommitmentHex(projectId, ENV, 2, dek),
      actorUserId: OWNER,
    });
    expect(complete.status).toBe(200);
    const otherDek = generateDek();
    const other = await rotateEnvironmentComposite(fixture, {
      environmentId: OTHER,
      newEpoch: 2,
      deks: await wrapDekForAll({
        projectId,
        environmentId: OTHER,
        epoch: 2,
        dek: otherDek,
        recipientUserIds: ALL_MEMBERS,
        signerUserId: OWNER,
      }),
      dekCommitmentHex: await testDekCommitmentHex(projectId, OTHER, 2, otherDek),
      actorUserId: OWNER,
    });
    expect(other.status).toBe(200);
  });
});

describe("R(E) — the append path (backfill — §12-6)", () => {
  it("addressing a current out-of-scope member is 422 scope-out-of-range, addressing an in-scope one is 204 (backfill after add_member)", async () => {
    const { envDek, otherDek } = await setupListed();
    const outOfScope = await requestJson("POST", `/environments/${OTHER}/deks`, token(OWNER), {
      deks: [
        await wrapDekTo({
          projectId,
          environmentId: OTHER,
          epoch: 1,
          dek: otherDek,
          recipient: identityOf(DEV),
          signer: identityOf(OWNER),
        }),
      ],
    });
    await expectDekRejected(outOfScope, "scope-out-of-range");
    const inScope = await requestJson("POST", `/environments/${ENV}/deks`, token(OWNER), {
      deks: [
        await wrapDekTo({
          projectId,
          environmentId: ENV,
          epoch: 1,
          dek: envDek,
          recipient: identityOf(DEV),
          signer: identityOf(OWNER),
        }),
      ],
    });
    expect(inScope.status).toBe(204);
    const mine = await requestJson("GET", `/environments/${ENV}/deks`, token(DEV));
    expect(mine.status).toBe(200);
    expect(((await mine.json()) as { deks: unknown[] }).deks).toHaveLength(1);
  });

  it("the reason-code order for member recipients is identify -> key -> scope (out-of-scope with a key mismatch is recipient-key-mismatch — the same order across classes)", async () => {
    const { otherDek } = await setupListed();
    const response = await requestJson("POST", `/environments/${OTHER}/deks`, token(OWNER), {
      deks: [
        await wrapDekTo({
          projectId,
          environmentId: OTHER,
          epoch: 1,
          dek: otherDek,
          recipient: { userId: DEV, encPubHex: identityOf(OWNER).encPubHex },
          signer: identityOf(OWNER),
        }),
      ],
    });
    await expectDekRejected(response, "recipient-key-mismatch");
  });

  it("the registrant's (signer = calling principal) scope hits 403 first: for an out-of-scope environment it never reaches recipient judgment", async () => {
    const { otherDek } = await setupListed();
    const response = await requestJson("POST", `/environments/${OTHER}/deks`, token(DEV), {
      deks: [
        await wrapDekTo({
          projectId,
          environmentId: OTHER,
          epoch: 1,
          dek: otherDek,
          recipient: identityOf(OWNER),
          signer: identityOf(DEV),
        }),
      ],
    });
    expect(response.status).toBe(403);
    expect(((await response.json()) as { reason: string }).reason).toBe("insufficient-scope");
  });

  it("a listed{} member is a recipient of no environment (not in the complete set, nor an addressable target)", async () => {
    const envDek = await createEnvironmentOk(fixture, ENV, "App");
    await appendOperation(fixture, OWNER, addMemberOp(identityOf(NOBODY), "reader", []));
    await createEnvironmentOk(fixture, OTHER, "Other");
    const wrap = await requestJson("POST", `/environments/${ENV}/deks`, token(OWNER), {
      deks: [
        await wrapDekTo({
          projectId,
          environmentId: ENV,
          epoch: 1,
          dek: envDek,
          recipient: identityOf(NOBODY),
          signer: identityOf(OWNER),
        }),
      ],
    });
    await expectDekRejected(wrap, "scope-out-of-range");
  });
});

const memberOf = (userId: string, encByte: string, sigByte: string, scope: MemberScope) =>
  [
    testUserId(userId),
    {
      userId: testUserId(userId),
      role: "member" as const,
      scope,
      devices: new Map([
        [
          `${encByte}${sigByte}`.repeat(8),
          {
            keyFingerprintHex: testKeyFingerprintHex(`${encByte}${sigByte}`.repeat(8)),
            encPubHex: encByte.repeat(32),
            encPubDigestHex: encByte.repeat(32),
            sigPubHex: sigByte.repeat(32),
            roleCap: "owner" as const,
            scope: { kind: "all" as const },
            addedSeq: 1,
          },
        ],
      ]),
    },
  ] as const;

describe("expectedWrapRecipientCount — the single definition of R(E) (CRYPTO_SPEC §6.2)", () => {
  it("counts members only when E ∈ scope and grants by disclosure scope (the same predicate across recipient classes)", () => {
    const fp = testKeyFingerprintHex("ab".repeat(16));
    const state: ChainState = {
      members: new Map([
        memberOf("user-all", "11", "21", { kind: "all" }),
        memberOf("user-dev", "12", "22", {
          kind: "listed",
          environmentIds: [testEnvironmentId("env-dev")],
        }),
        memberOf("user-none", "13", "23", { kind: "listed", environmentIds: [] }),
      ]),
      serverGrants: new Map([
        [
          fp,
          {
            serverKeyFingerprintHex: fp,
            serverEncPubHex: "44".repeat(1216),
            serverEncPubDigestHex: "44".repeat(32),
            grantSeq: 1,
            scopeEnvironmentIds: [testEnvironmentId("env-prod")],
            leasePolicy: [],
          },
        ],
      ]),
      environments: new Map(),
      checkpoints: new Map(),
      approvalPolicy: null,
      pendingProposals: new Map(),
      namedServerKeys: new Map([["44".repeat(1216), fp]]),
      headSeq: 1,
      headHashHex: "00".repeat(32),
    };
    expect(expectedWrapRecipientCount(state, testEnvironmentId("env-dev"))).toBe(2);
    expect(expectedWrapRecipientCount(state, testEnvironmentId("env-prod"))).toBe(2);
    expect(expectedWrapRecipientCount(state, testEnvironmentId("env-future"))).toBe(1);
  });
});
