import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import {
  addMemberOp,
  buildChain,
  type BuiltChain,
  type GeneratedIdentity,
  generateIdentity,
  genesisOp,
} from "@maruhi/test-kit";
import { afterEach, beforeAll, describe, expect, it } from "vite-plus/test";

import { runCli } from "../src/cli.ts";
import { servedChain } from "./support/chain-handler.ts";
import { makeTestEnv, seedConfig, seedSession, type TestEnv } from "./support/env.ts";
import { type MockHandler, MockServer, onEndpoint } from "./support/server.ts";

let inviter: GeneratedIdentity;
let acceptor: GeneratedIdentity;

const servers: MockServer[] = [];

beforeAll(async () => {
  inviter = await generateIdentity("user-inviter-11");
  acceptor = await generateIdentity("user-acceptor-22");
});

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.close()));
});

function chainHandler(built: BuiltChain): MockHandler {
  return onEndpoint("membership.get", { projectId: built.projectId }, () => ({
    status: 200,
    json: servedChain(built.projectId, built.entries, built.hashes),
  }));
}

async function memberEnv(built: BuiltChain): Promise<TestEnv> {
  const server = await MockServer.start([chainHandler(built)]);
  servers.push(server);
  const env = await makeTestEnv();
  seedSession(env, server.origin, acceptor);
  await seedConfig(env, { server: server.origin, defaultProject: built.projectId });
  return env;
}

async function seedAnchor(
  env: TestEnv,
  projectId: string,
  anchor: Readonly<Record<string, unknown>>,
): Promise<void> {
  await mkdir(env.pinsDir, { recursive: true });
  await writeFile(
    join(env.pinsDir, `${projectId}.json`),
    JSON.stringify({ v: 1, anchor, issued: {} }),
  );
}

describe("the invite-link anchor's machine cross-check (first sync — §6.3 (a) / §6.5)", () => {
  it("succeeds when head inclusion + inviter-FP membership agree, persisting verifiedAtSeq", async () => {
    const built = await buildChain([
      { actor: inviter, operation: genesisOp(inviter) },
      { actor: inviter, operation: addMemberOp(acceptor, "member") },
    ]);
    const env = await memberEnv(built);
    await seedAnchor(env, built.projectId, {
      headSeq: 1,
      headHashHex: built.hashes[0],
      inviterUserId: inviter.userId,
      inviterKeyFingerprintHex: inviter.fingerprintHex,
      inviterEncPubDigestHex: inviter.encPubDigestHex,
      inviterSigPubHex: inviter.sigPubHex,
      verifiedAtSeq: null,
    });

    expect(await runCli(["project", "verify"], env.layer)).toBe(0);
    expect(env.logs.join("\n")).toContain("Invite-link anchor check passed");

    const pins = JSON.parse(
      await readFile(join(env.pinsDir, `${built.projectId}.json`), "utf8"),
    ) as { anchor: { verifiedAtSeq: number | null } };
    expect(pins.anchor.verifiedAtSeq).toBe(2);

    env.logs.length = 0;
    expect(await runCli(["project", "verify"], env.layer)).toBe(0);
    expect(env.logs.join("\n")).not.toContain("Invite-link anchor check passed");
  });

  it("refuses a chain not containing the pinned head (rollback, fork distribution)", async () => {
    const built = await buildChain([
      { actor: inviter, operation: genesisOp(inviter) },
      { actor: inviter, operation: addMemberOp(acceptor, "member") },
    ]);
    const env = await memberEnv(built);
    await seedAnchor(env, built.projectId, {
      headSeq: 2,
      headHashHex: "9a".repeat(32),
      inviterUserId: inviter.userId,
      inviterKeyFingerprintHex: inviter.fingerprintHex,
      inviterEncPubDigestHex: inviter.encPubDigestHex,
      inviterSigPubHex: inviter.sigPubHex,
      verifiedAtSeq: null,
    });

    expect(await runCli(["project", "verify"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "does not contain the verified head pinned in the invite link (seq=2)",
    );
  });

  it("refuses a chain where the inviter FP disagrees with the membership at the pinned head", async () => {
    const built = await buildChain([
      { actor: inviter, operation: genesisOp(inviter) },
      { actor: inviter, operation: addMemberOp(acceptor, "member") },
    ]);
    const env = await memberEnv(built);
    await seedAnchor(env, built.projectId, {
      headSeq: 1,
      headHashHex: built.hashes[0],
      inviterUserId: inviter.userId,
      inviterKeyFingerprintHex: "7b".repeat(16),
      inviterEncPubDigestHex: "78".repeat(32),
      inviterSigPubHex: inviter.sigPubHex,
      verifiedAtSeq: null,
    });

    expect(await runCli(["project", "verify"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain("does not match the chain member at the pinned head");
  });

  it("refuses a chain where the inviter device's enc key does not hash to the link's ie= (§6.3 (a), maruhi/v2)", async () => {
    const built = await buildChain([
      { actor: inviter, operation: genesisOp(inviter) },
      { actor: inviter, operation: addMemberOp(acceptor, "member") },
    ]);
    const env = await memberEnv(built);
    await seedAnchor(env, built.projectId, {
      headSeq: 1,
      headHashHex: built.hashes[0],
      inviterUserId: inviter.userId,
      inviterKeyFingerprintHex: inviter.fingerprintHex,
      inviterEncPubDigestHex: acceptor.encPubDigestHex,
      inviterSigPubHex: inviter.sigPubHex,
      verifiedAtSeq: null,
    });

    expect(await runCli(["project", "verify"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "the chain member's encryption key at the pinned head does not hash to the link's inviter key digest (ie=)",
    );
  });

  it("refuses a chain where the inviter's sig key (is=) disagrees with the key enrolled at the pinned head", async () => {
    const built = await buildChain([
      { actor: inviter, operation: genesisOp(inviter) },
      { actor: inviter, operation: addMemberOp(acceptor, "member") },
    ]);
    const env = await memberEnv(built);
    await seedAnchor(env, built.projectId, {
      headSeq: 1,
      headHashHex: built.hashes[0],
      inviterUserId: inviter.userId,
      inviterKeyFingerprintHex: inviter.fingerprintHex,
      inviterEncPubDigestHex: inviter.encPubDigestHex,
      inviterSigPubHex: "7b".repeat(32),
      verifiedAtSeq: null,
    });

    expect(await runCli(["project", "verify"], env.layer)).toBe(1);
    expect(env.errors.join("\n")).toContain(
      "the link's inviter signing key (is=) does not match the chain member's key at the pinned head",
    );
  });

  it("a corrupt pin file is fail-open (warn + continue without the anchor check)", async () => {
    const built = await buildChain([
      { actor: inviter, operation: genesisOp(inviter) },
      { actor: inviter, operation: addMemberOp(acceptor, "member") },
    ]);
    const env = await memberEnv(built);
    await mkdir(env.pinsDir, { recursive: true });
    await writeFile(join(env.pinsDir, `${built.projectId}.json`), "{broken");

    expect(await runCli(["project", "verify"], env.layer)).toBe(0);
    expect(env.errors).toEqual([
      "Note: this project has no local floor yet (first sync). Persistent rollback / omission detection takes effect from the next run",
      "Warning: cannot read the invite-pin file (it is corrupt). Continuing without the anchor check — your local state may have been modified or deleted unintentionally. Be careful if you do not recognize this",
    ]);
  });
});
