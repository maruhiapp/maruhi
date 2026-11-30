import {
  computeHandoffRequestId,
  decodeHandoffCode,
  decodeHex,
  encodeHandoffCode,
  encodeHex,
  type EncryptionKeyPair,
  exportEncryptionPublicKey,
  generateEncryptionKeyPair,
  generateMasterWrapKek,
  importEncryptionPublicKey,
  openHandoffValue,
  sealGuardianShare,
  sealHandoffValue,
  wrapMasterBlob,
} from "@maruhi/crypto";
import {
  addDeviceOp,
  buildChain,
  type GeneratedIdentity,
  generateIdentity,
  genesisOp,
} from "@maruhi/test-kit";
import type { ApiSuccess } from "@maruhi/test-kit/api";
import { Redacted } from "effect";
import { afterEach, beforeAll, describe, expect, it } from "vite-plus/test";

import { runCli } from "../src/cli.ts";
import {
  masterKeyEntryName,
  parseStoredMasterKey,
  serializeStoredMasterKey,
  type StoredMasterKey,
  tokenEntryName,
} from "../src/keychain.ts";
import { loadedRecord } from "./support/ledger.ts";
import { appendableProjectHandlers, projectListHandlerOf } from "./support/chain-handler.ts";
import { makeTestEnv, seedConfig, seedSession, type TestEnv } from "./support/env.ts";
import { type MockHandler, MockServer, onEndpoint } from "./support/server.ts";
import { advanceUntilSettled, waitFor, withTestClock } from "./support/test-clock.ts";

let ward: GeneratedIdentity;
let reserve: GeneratedIdentity;
let alice: GeneratedIdentity;

const servers: MockServer[] = [];
const GROUP_ID = "01J9Z8Y7X6W5V4T3S2R1Q0P9N8";
const FAR_FUTURE_MS = Date.now() + 10 * 60 * 1000;

beforeAll(async () => {
  ward = await generateIdentity("user-ward-0001");
  reserve = await generateIdentity("user-ward-0001");
  alice = await generateIdentity("user-alice-0002");
});

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

const hex = (value: string): Uint8Array => {
  const bytes = decodeHex(value);
  if (bytes === null) throw new Error("hex");
  return bytes;
};

function recordOf(user: GeneratedIdentity): StoredMasterKey {
  return {
    suite: "maruhi/v2",
    encSkHex: Redacted.make(user.encSkHex),
    sigSkSeedHex: Redacted.make(user.sigSkSeedHex),
    ...(user === reserve ? { kind: "reserve" as const } : {}),
  };
}

interface Started {
  readonly env: TestEnv;
  readonly server: MockServer;
}

async function start(handlers: readonly MockHandler[]): Promise<Started> {
  const server = await MockServer.start(handlers);
  servers.push(server);
  const env = await makeTestEnv();
  await seedConfig(env, { server: server.origin });
  return { env, server };
}

function seedTokenOnly(env: TestEnv, origin: string, user: GeneratedIdentity): void {
  env.keychain.set(
    tokenEntryName(origin),
    JSON.stringify({
      token: "maruhi_pat_stored",
      userId: user.userId,
      tokenId: "tok_1",
      expiresAtMs: 4_102_444_800_000,
    }),
  );
}

function displayedCode(env: TestEnv): string {
  const line = env.errors.find((entry) => /^ {4}[A-Z2-7]{4}(-[A-Z2-7]{2,4}){14}$/.test(entry));
  if (line === undefined) {
    throw new Error("handoff code line not found in stderr output");
  }
  return line.trim();
}

let createdEphemeralPubHex: string | null = null;

async function decodeDisplayed(env: TestEnv): Promise<{
  readonly publicKey: Uint8Array;
  readonly requestId: string;
}> {
  const decoded = await decodeHandoffCode(displayedCode(env));
  if (!decoded.ok) throw new Error("code did not decode");
  if (createdEphemeralPubHex === null) throw new Error("no handoff request was created");
  const publicKey = hex(createdEphemeralPubHex);
  const recomputed = await computeHandoffRequestId(publicKey);
  if (!recomputed.ok || recomputed.value !== decoded.value) {
    throw new Error("the displayed code does not name the registered E.pub");
  }
  return { publicKey, requestId: decoded.value };
}

interface ApprovalWire {
  readonly source: string;
  readonly shareIndex: number;
  readonly approverUserId: string;
  readonly approverKeyFingerprintHex: string;
  readonly encHex: string;
  readonly ciphertextHex: string;
  readonly createdAtMs: number;
}

async function wrappedReserve(kek: Uint8Array): Promise<{
  readonly nonceHex: string;
  readonly ciphertextHex: string;
}> {
  const wrapped = await wrapMasterBlob({
    kek,
    masterSecretBlob: new TextEncoder().encode(serializeStoredMasterKey(recordOf(reserve))),
    context: { userId: ward.userId, kind: "guardian", wrapRef: GROUP_ID, mode: "any" },
  });
  if (!wrapped.ok) throw new Error("wrap");
  return {
    nonceHex: encodeHex(wrapped.value.nonce),
    ciphertextHex: encodeHex(wrapped.value.ciphertext),
  };
}

async function guardianApprovalFor(
  env: TestEnv,
  approver: GeneratedIdentity,
  kek: Uint8Array,
  sealedAs: GeneratedIdentity = approver,
): Promise<ApprovalWire> {
  const { publicKey, requestId } = await decodeDisplayed(env);
  const ephemeral = await importEncryptionPublicKey(publicKey);
  if (!ephemeral.ok) throw new Error("ephemeral");
  const sealed = await sealHandoffValue({
    ephemeralPublicKey: ephemeral.value,
    value: kek,
    context: {
      userId: ward.userId,
      requestId,
      source: GROUP_ID,
      shareIndex: 1,
      approverUserId: sealedAs.userId,
    },
  });
  if (!sealed.ok) throw new Error("seal");
  return {
    source: GROUP_ID,
    shareIndex: 1,
    approverUserId: approver.userId,
    approverKeyFingerprintHex: approver.fingerprintHex,
    encHex: encodeHex(sealed.value.enc),
    ciphertextHex: encodeHex(sealed.value.ciphertext),
    createdAtMs: Date.now(),
  };
}

type GuardianGroups = ApiSuccess<"keyWraps.status">["guardianGroups"];

function statusHandler(groups: GuardianGroups): MockHandler {
  return onEndpoint("keyWraps.status", () => ({
    status: 200,
    json: {
      recoveryCode: { registered: false, updatedAtMs: null },
      passkeys: [],
      guardianGroups: groups,
    },
  }));
}

function aliceAnyGroup(): GuardianGroups[number] {
  return {
    groupId: GROUP_ID,
    mode: "any",
    createdAtMs: 1754006400000,
    guardians: [
      {
        shareIndex: 1,
        guardianUserId: alice.userId,
        guardianKeyFingerprintHex: alice.fingerprintHex,
      },
    ],
  };
}

interface CreateBody {
  readonly requestId: string;
  readonly ephemeralPubHex: string;
}

function createHandler(record: (body: CreateBody) => void): MockHandler {
  return onEndpoint("keyWraps.handoffCreate", (request) => {
    const body = request.body as CreateBody;
    createdEphemeralPubHex = body.ephemeralPubHex;
    record(body);
    return { status: 200, json: { expiresAtMs: FAR_FUTURE_MS } };
  });
}

function approvalsHandler(build: () => Promise<readonly ApprovalWire[]>): MockHandler {
  return onEndpoint("keyWraps.handoffApprovals", async () => ({
    status: 200,
    json: { approvals: await build() },
  }));
}

function groupHandler(wrap: {
  readonly nonceHex: string;
  readonly ciphertextHex: string;
}): MockHandler {
  return onEndpoint("keyWraps.guardianGet", { groupId: GROUP_ID }, () => ({
    status: 200,
    json: {
      groupId: GROUP_ID,
      mode: "any",
      wrap: { suite: "maruhi/v2", ...wrap },
      createdAtMs: 1754006400000,
    },
  }));
}

const noProjectsHandler: MockHandler = onEndpoint("membership.list", () => ({
  status: 200,
  json: { projects: [] },
}));

const cancelHandler: MockHandler = onEndpoint("keyWraps.handoffCancel", () => ({ status: 204 }));

describe("maruhi key recover --handoff (the requester)", () => {
  it("guardian (any): opens the ledger wrap with the share, never stores the reserve key, and issues a fresh device key", async () => {
    const kek = generateMasterWrapKek();
    const chain = await buildChain([
      { actor: ward, operation: genesisOp(ward) },
      { actor: ward, operation: addDeviceOp(reserve, "owner") },
    ]);
    let createBody: CreateBody | null = null;
    const { env, server } = await start([
      createHandler((body) => {
        createBody = body;
      }),
      statusHandler([aliceAnyGroup()]),
      approvalsHandler(async () => [await guardianApprovalFor(env, alice, kek)]),
      groupHandler(await wrappedReserve(kek)),
      projectListHandlerOf([chain]),
      ...appendableProjectHandlers(chain),
      cancelHandler,
    ]);
    seedTokenOnly(env, server.origin, ward);
    env.setPromptResponses(["yes"]);
    expect(await runCli(["key", "recover", "--handoff"], env.layer)).toBe(0);
    const { publicKey, requestId } = await decodeDisplayed(env);
    expect((createBody as CreateBody | null)?.requestId).toBe(requestId);
    expect((createBody as CreateBody | null)?.ephemeralPubHex).toBe(encodeHex(publicKey));
    const stored = env.keychain.get(masterKeyEntryName(server.origin, ward.userId));
    expect(stored).toBeDefined();
    expect(stored).not.toContain(reserve.encSkHex);
    expect(stored).not.toContain(reserve.encPubHex);
    expect(stored).not.toContain(ward.encSkHex);
    const parsed = parseStoredMasterKey(stored ?? "");
    if (parsed === null) throw new Error("expected a device-key record in the keychain");
    const restored = await loadedRecord(parsed);
    expect(restored.encPubHex).not.toBe(reserve.encPubHex);
    const errors = env.errors.join("\n");
    expect(errors).toContain("Handoff code (a digest of a public key, not a secret)");
    expect(errors).toContain(`Registered guardian groups: ${GROUP_ID} (any, 1 guardians)`);
    expect(errors).toContain(
      "the reserve key was discarded from memory; it stays sealed in the recovery ledger only. This device now signs with its own key",
    );
    const logs = env.logs.join("\n");
    expect(logs).toContain(
      `approved by ${alice.userId} (guardian, group ${GROUP_ID}; device key fingerprint ${alice.fingerprintHex})`,
    );
    expect(logs).toContain(
      `Opened key ${reserve.fingerprintHex} from the recovery ledger. It is used only to register this machine's new device key, then discarded`,
    );
    expect(logs).toContain("Generated this device's key");
    expect(logs).toMatch(/key fingerprint: [0-9a-f]{32}/);
    expect(logs).not.toContain(`key fingerprint: ${reserve.fingerprintHex}`);
    expect(env.prompts).toEqual([]);
    expect(errors).toContain(
      `Note: recorded ${reserve.fingerprintHex} on this machine as your reserve key`,
    );
    expect(logs).not.toContain(reserve.encSkHex);
    expect(errors).not.toContain(reserve.encSkHex);
    expect(
      server.requests.some(
        (r) => r.method === "GET" && r.path === `/auth/key-wraps/guardians/${GROUP_ID}`,
      ),
    ).toBe(true);
    expect(server.requests.some((r) => r.method === "DELETE")).toBe(true);
  });

  it("an approval mismatched to the request's context fails to decrypt and stores no key", async () => {
    const kek = generateMasterWrapKek();
    const { env, server } = await start([
      createHandler(() => {}),
      statusHandler([aliceAnyGroup()]),
      approvalsHandler(async () => [await guardianApprovalFor(env, alice, kek, ward)]),
      groupHandler(await wrappedReserve(kek)),
      noProjectsHandler,
      cancelHandler,
    ]);
    seedTokenOnly(env, server.origin, ward);
    expect(await runCli(["key", "recover", "--handoff"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      `Cannot open the approval from ${alice.userId}: it was not sealed to this request's key, or its context was altered in transit. The handoff was aborted — re-run and hand the new code to the guardians again`,
    );
    expect(env.keychain.get(masterKeyEntryName(server.origin, ward.userId))).toBeUndefined();
    expect(server.requests.some((r) => r.path === `/auth/key-wraps/guardians/${GROUP_ID}`)).toBe(
      false,
    );
  });

  it("creates no request and suggests another unsealing means when there is no guardian", async () => {
    const { env, server } = await start([createHandler(() => {}), statusHandler([])]);
    seedTokenOnly(env, server.origin, ward);
    expect(await runCli(["key", "recover", "--handoff"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "You have no guardians registered, so nobody can approve a handoff. Open the reserve key with your recovery code (`maruhi key recover`) or a passkey (`--passkey`) instead",
    );
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);
  });

  it("ends the approval wait at the request's expiry with the full message (the round past the deadline never fetches)", async () => {
    let fetches = 0;
    const { env, server } = await start([
      onEndpoint("keyWraps.handoffCreate", () => ({
        status: 200,
        json: { expiresAtMs: Date.now() + 2_000 },
      })),
      statusHandler([aliceAnyGroup()]),
      approvalsHandler(async () => {
        fetches += 1;
        return [];
      }),
    ]);
    seedTokenOnly(env, server.origin, ward);
    const { layer, testClock } = await withTestClock(env.layer);
    const run = runCli(["key", "recover", "--handoff"], layer);
    await waitFor(() => (fetches === 1 ? true : undefined));
    await advanceUntilSettled(testClock, run);
    expect(await run).toBe(1);
    expect(fetches).toBe(1);
    expect(env.errors.at(-1)).toBe(
      "maruhi: The handoff request expired without enough approvals (0 received). Re-run to issue a new code",
    );
  });

  it("refuses the request on a device that already has a key", async () => {
    const { env, server } = await start([createHandler(() => {})]);
    seedSession(env, server.origin, ward);
    expect(await runCli(["key", "recover", "--handoff"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "A device key already exists on this machine, so there is nothing to recover here. To add this machine as another device of yours, run `maruhi device add` and approve it from a registered device; if an earlier `maruhi key recover` was interrupted before every project registered this device, re-run with --resume",
    );
    expect(server.requests).toHaveLength(0);
  });

  it("refuses the request in agent environments and non-terminals", async () => {
    const { env, server } = await start([createHandler(() => {})]);
    seedTokenOnly(env, server.origin, ward);
    env.setAgent({ isAgent: true, name: "test-agent" });
    expect(await runCli(["key", "recover", "--handoff"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "Refused to request a key handoff because an AI agent environment was detected (the restored reserve key would land in the agent's session; run this yourself on a human interactive terminal)",
    );
    env.setAgent({ isAgent: false });
    env.setTerminal({ stdout: false });
    expect(await runCli(["key", "recover", "--handoff"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "Key handoff requests are only allowed on an interactive terminal (stdin, stdout, and stderr must all be terminals; pipes, redirects, CI, and AI agents are refused)",
    );
    expect(server.requests).toHaveLength(0);
  });
});

async function makeRequester(): Promise<{
  readonly keyPair: EncryptionKeyPair;
  readonly ephemeralPubHex: string;
  readonly code: string;
  readonly requestId: string;
}> {
  const keyPair = await generateEncryptionKeyPair();
  const publicKey = await exportEncryptionPublicKey(keyPair.publicKey);
  const requestId = await computeHandoffRequestId(publicKey);
  if (!requestId.ok) throw new Error("request id");
  const code = await encodeHandoffCode(requestId.value);
  if (!code.ok) throw new Error("code");
  return {
    keyPair,
    ephemeralPubHex: encodeHex(publicKey),
    code: code.value,
    requestId: requestId.value,
  };
}

interface ApproveBody {
  readonly source: string;
  readonly shareIndex: number;
  readonly approverKeyFingerprintHex: string;
  readonly encHex: string;
  readonly ciphertextHex: string;
}

function lookupOf(
  wardUser: GeneratedIdentity,
  wardLogin: string | null,
  ephemeralPubHex: string,
): ApiSuccess<"keyWraps.handoffLookup"> {
  return {
    wardUserId: wardUser.userId,
    wardLogin,
    expiresAtMs: FAR_FUTURE_MS,
    ephemeralPubHex,
    roles: [{ groupId: GROUP_ID, mode: "any", shareIndex: 1 }],
  };
}

function lookupHandler(requestId: string, json: ApiSuccess<"keyWraps.handoffLookup">): MockHandler {
  return onEndpoint("keyWraps.handoffLookup", { requestId }, () => ({ status: 200, json }));
}

function approveHandler(requestId: string, record: (body: ApproveBody) => void): MockHandler {
  return onEndpoint("keyWraps.handoffApprove", { requestId }, (request) => {
    record(request.body as ApproveBody);
    return { status: 204 };
  });
}

async function sealedShareFor(
  guardian: GeneratedIdentity,
  kek: Uint8Array,
): Promise<{ readonly encHex: string; readonly ciphertextHex: string }> {
  const publicKey = await importEncryptionPublicKey(hex(guardian.encPubHex));
  if (!publicKey.ok) throw new Error("guardian pub");
  const share = await sealGuardianShare({
    guardianPublicKey: publicKey.value,
    share: kek,
    context: {
      userId: ward.userId,
      groupId: GROUP_ID,
      mode: "any",
      shareIndex: 1,
      guardianUserId: guardian.userId,
    },
  });
  if (!share.ok) throw new Error("share");
  return { encHex: encodeHex(share.value.enc), ciphertextHex: encodeHex(share.value.ciphertext) };
}

function myShareHandler(
  rows: readonly {
    readonly guardianKeyFingerprintHex: string;
    readonly guardianEncPubHex: string;
    readonly encHex: string;
    readonly ciphertextHex: string;
  }[],
): MockHandler {
  return onEndpoint("keyWraps.myShare", { groupId: GROUP_ID }, () => ({
    status: 200,
    json: {
      groupId: GROUP_ID,
      wardUserId: ward.userId,
      mode: "any",
      shareIndex: 1,
      deviceShares: rows,
    },
  }));
}

describe("maruhi guardian approve <code> (the approver)", () => {
  it("guardian: opens the share row addressed to their device and re-seals to E.pub (any)", async () => {
    const requester = await makeRequester();
    const kek = generateMasterWrapKek();
    const mine = await sealedShareFor(alice, kek);
    const other = await sealedShareFor(ward, kek);
    let approved: ApproveBody | null = null;
    const { env, server } = await start([
      lookupHandler(requester.requestId, lookupOf(ward, null, requester.ephemeralPubHex)),
      myShareHandler([
        {
          guardianKeyFingerprintHex: "00".repeat(16),
          guardianEncPubHex: ward.encPubHex,
          ...other,
        },
        {
          guardianKeyFingerprintHex: alice.fingerprintHex,
          guardianEncPubHex: alice.encPubHex,
          ...mine,
        },
      ]),
      approveHandler(requester.requestId, (body) => {
        approved = body;
      }),
    ]);
    seedSession(env, server.origin, alice);
    env.setPromptResponses(["yes"]);
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(0);
    const body = approved as ApproveBody | null;
    if (body === null) throw new Error("no approval");
    expect(body.source).toBe(GROUP_ID);
    expect(body.shareIndex).toBe(1);
    expect(body.approverKeyFingerprintHex).toBe(alice.fingerprintHex);
    expect(body).not.toHaveProperty("blob");
    const opened = await openHandoffValue({
      ephemeralKeyPair: requester.keyPair,
      wrapped: { enc: hex(body.encHex), ciphertext: hex(body.ciphertextHex) },
      context: {
        userId: ward.userId,
        requestId: requester.requestId,
        source: GROUP_ID,
        shareIndex: 1,
        approverUserId: alice.userId,
      },
    });
    if (!opened.ok) throw new Error("open");
    expect(opened.value).toEqual(kek);
    const logs = env.logs.join("\n");
    expect(logs).toContain(`Handoff request from ${ward.userId} — you are their guardian`);
    expect(logs).toContain(`  groups: ${GROUP_ID} (any, share 1)`);
    expect(logs).toContain(`Approved share 1 of group ${GROUP_ID}`);
    expect(env.prompts).toContain(`Type yes to approve the handoff for ${ward.userId}: `);
    expect(env.errors.join("\n")).toContain(
      "the approval was sealed to the requester's one-time key and nothing was stored on this device",
    );
    expect(logs).not.toContain(encodeHex(kek));
    expect(logs).not.toContain(alice.encSkHex);
    expect(env.errors.join("\n")).not.toContain(alice.encSkHex);
  });

  it("guardian: sends nothing when no share row is addressed to this device", async () => {
    const requester = await makeRequester();
    const kek = generateMasterWrapKek();
    const { env, server } = await start([
      lookupHandler(requester.requestId, lookupOf(ward, null, requester.ephemeralPubHex)),
      myShareHandler([
        {
          guardianKeyFingerprintHex: "00".repeat(16),
          guardianEncPubHex: alice.encPubHex,
          ...(await sealedShareFor(alice, kek)),
        },
      ]),
      approveHandler(requester.requestId, () => {}),
    ]);
    seedSession(env, server.origin, alice);
    env.setPromptResponses(["yes"]);
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      `Your share of group ${GROUP_ID} is not sealed to this device (fingerprint ${alice.fingerprintHex}). Approve from one of your devices it was sealed to, or ask ${ward.userId} to re-add the group after this device was registered`,
    );
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);
  });

  it("guardian: refuses a served E.pub that does not hash to the carried code (CRYPTO_SPEC §8.4) and seals nothing", async () => {
    const requester = await makeRequester();
    const attacker = await makeRequester();
    const kek = generateMasterWrapKek();
    const { env, server } = await start([
      lookupHandler(requester.requestId, lookupOf(ward, null, attacker.ephemeralPubHex)),
      myShareHandler([
        {
          guardianKeyFingerprintHex: alice.fingerprintHex,
          guardianEncPubHex: alice.encPubHex,
          ...(await sealedShareFor(alice, kek)),
        },
      ]),
      approveHandler(requester.requestId, () => {}),
    ]);
    seedSession(env, server.origin, alice);
    env.setPromptResponses(["yes"]);
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).not.toBe(0);
    expect(env.errors.join("\n")).toContain(
      "The server returned a handoff key that does not match the code you were given (CRYPTO_SPEC §8.4). Nothing was sealed",
    );
    expect(env.prompts).toEqual([]);
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);
  });

  it("you cannot approve your own request (device migration does not go through the handoff)", async () => {
    const requester = await makeRequester();
    const { env, server } = await start([
      lookupHandler(requester.requestId, lookupOf(ward, null, requester.ephemeralPubHex)),
      approveHandler(requester.requestId, () => {}),
    ]);
    seedSession(env, server.origin, ward);
    env.setPromptResponses(["yes"]);
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "This handoff request is your own. Only your guardians can approve it (device migration no longer goes through a handoff — register a new device with `maruhi device add` / `maruhi device approve`)",
    );
    expect(env.prompts).toHaveLength(0);
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);
  });

  it("anything but yes sends nothing / an unknown request is guided / a malformed code is refused", async () => {
    const requester = await makeRequester();
    const { env, server } = await start([
      lookupHandler(requester.requestId, lookupOf(ward, null, requester.ephemeralPubHex)),
      approveHandler(requester.requestId, () => {}),
      onEndpoint("keyWraps.handoffLookup", () => ({
        status: 404,
        json: { _tag: "HandoffNotFound" },
      })),
    ]);
    seedSession(env, server.origin, alice);
    env.setPromptResponses(["no"]);
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "The handoff approval was cancelled (nothing was sent)",
    );
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);

    const other = await makeRequester();
    expect(await runCli(["guardian", "approve", other.code], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "No pending handoff request matches this code (it is unknown, expired, or you are not one of the requester's guardians)",
    );

    expect(await runCli(["guardian", "approve", requester.code.slice(0, -1)], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "The handoff code is malformed (58 characters in groups of 4; hyphens, spaces, and letter case are ignored). Copy it again from the requesting device",
    );
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);
  });

  it("a malformed code is refused with the full wording (nothing is sent)", async () => {
    const { env, server } = await start([]);
    seedSession(env, server.origin, alice);
    expect(await runCli(["guardian", "approve", "AAAA-BBBB"], env.layer)).toBe(1);
    expect(env.errors).toEqual([
      "maruhi: The handoff code is malformed (58 characters in groups of 4; hyphens, spaces, and letter case are ignored). Copy it again from the requesting device",
    ]);
    expect(server.requests).toHaveLength(0);
  });

  it("a share row sealed to this device that does not open is refused (the full message)", async () => {
    const requester = await makeRequester();
    const kek = generateMasterWrapKek();
    const mine = await sealedShareFor(alice, kek);
    const tampered = `${mine.ciphertextHex.slice(0, -2)}${mine.ciphertextHex.endsWith("00") ? "01" : "00"}`;
    const { env, server } = await start([
      lookupHandler(requester.requestId, lookupOf(ward, null, requester.ephemeralPubHex)),
      myShareHandler([
        {
          guardianKeyFingerprintHex: alice.fingerprintHex,
          guardianEncPubHex: alice.encPubHex,
          encHex: mine.encHex,
          ciphertextHex: tampered,
        },
      ]),
      approveHandler(requester.requestId, () => {}),
    ]);
    seedSession(env, server.origin, alice);
    env.setPromptResponses(["yes"]);
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(1);
    expect(env.errors).toEqual([
      "maruhi: Cannot open your guardian share with the device key on this machine. The ward may have sealed the group to a previous key of yours, or before this device was registered — ask them to re-add you with `maruhi guardian add`",
    ]);
    expect(server.requests.filter((r) => r.method === "POST")).toHaveLength(0);
  });

  it("refuses to approve in agent environments and non-terminals", async () => {
    const requester = await makeRequester();
    const { env, server } = await start([approveHandler(requester.requestId, () => {})]);
    seedSession(env, server.origin, alice);
    env.setAgent({ isAgent: true, name: "test-agent" });
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "Refused to approve a key handoff because an AI agent environment was detected (approving hands out key material; run this yourself on a human interactive terminal)",
    );
    env.setAgent({ isAgent: false });
    env.setTerminal({ stdin: false });
    expect(await runCli(["guardian", "approve", requester.code], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "Key handoff approvals are only allowed on an interactive terminal (stdin, stdout, and stderr must all be terminals; pipes, redirects, CI, and AI agents are refused)",
    );
    expect(server.requests).toHaveLength(0);
  });
});
