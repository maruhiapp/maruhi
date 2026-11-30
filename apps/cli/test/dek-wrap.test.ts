import { unwrapDek, verifyDekWrapSignature } from "@maruhi/crypto";
import { testKeyFingerprintHex, unwrapResult } from "@maruhi/crypto/test-support";
import {
  generateIdentity,
  hexBytes,
  testEnvironmentId,
  testProjectId,
  testUserId,
} from "@maruhi/test-kit";
import { Redacted } from "effect";
import { describe, expect, it } from "vite-plus/test";

import { wrapAndSignFor } from "../src/dek-wrap.ts";

function serverRecipient(serverEncPubHex: string, serverEncPubDigestHex = "00".repeat(32)) {
  return {
    kind: "server" as const,
    grant: {
      serverKeyFingerprintHex: testKeyFingerprintHex("ab".repeat(16)),
      serverEncPubHex,
      serverEncPubDigestHex,
      grantSeq: 1,
      scopeEnvironmentIds: [testEnvironmentId("prod")],
      leasePolicy: [],
    },
  };
}

describe("wrapAndSignFor", () => {
  it("fails with the hex-decode reason for a non-hex recipient enc key", async () => {
    const signer = await generateIdentity("user-signer-0001");
    const built = await wrapAndSignFor({
      projectId: testProjectId("aa".repeat(32)),
      environmentId: testEnvironmentId("prod"),
      epoch: 1,
      dek: Redacted.make(new Uint8Array(32), { label: "dek" }),
      recipient: serverRecipient("not-hex"),
      signerUserId: signer.userId,
      signingKeyPair: signer.sigKeyPair,
    });
    expect(built).toEqual({
      kind: "failed",
      reason: "Cannot decode the recipient's enc public-key hex",
    });
  });

  it("fails with the key-import reason for an enc key that is hex but not a public key", async () => {
    const signer = await generateIdentity("user-signer-0001");
    const built = await wrapAndSignFor({
      projectId: testProjectId("aa".repeat(32)),
      environmentId: testEnvironmentId("prod"),
      epoch: 1,
      dek: Redacted.make(new Uint8Array(32), { label: "dek" }),
      recipient: serverRecipient("abcd"),
      signerUserId: signer.userId,
      signingKeyPair: signer.sigKeyPair,
    });
    expect(built).toEqual({
      kind: "failed",
      reason: "Cannot load the recipient's enc public key",
    });
  });

  it("wraps and signs for a valid recipient ({kind: 'ok'} shape)", async () => {
    const signer = await generateIdentity("user-signer-0001");
    const server = await generateIdentity("user-server-0001");
    const projectId = "aa".repeat(32);
    const dek = new Uint8Array(32).map((_, index) => index);
    const built = await wrapAndSignFor({
      projectId: testProjectId(projectId),
      environmentId: testEnvironmentId("prod"),
      epoch: 1,
      dek: Redacted.make(dek, { label: "dek" }),
      recipient: serverRecipient(server.encPubHex, server.encPubDigestHex),
      signerUserId: signer.userId,
      signingKeyPair: signer.sigKeyPair,
    });
    expect(built.kind).toBe("ok");
    if (built.kind !== "ok") {
      throw new Error("expected an ok wrap");
    }
    expect(built.wrap).toMatchObject({
      suite: "maruhi/v2",
      epoch: 1,
      recipientClass: "server",
      recipientUserId: "ab".repeat(16),
      recipientEncPubDigestHex: server.encPubDigestHex,
    });
    unwrapResult(
      await verifyDekWrapSignature({
        context: {
          suite: built.wrap.suite,
          projectId: testProjectId(projectId),
          environmentId: testEnvironmentId("prod"),
          epoch: 1,
          recipientUserId: testUserId("ab".repeat(16)),
          recipientEncPubDigestHex: server.encPubDigestHex,
          encHex: built.wrap.encHex,
          ciphertextHex: built.wrap.ciphertextHex,
          signerUserId: signer.userId,
        },
        signatureHex: built.wrap.signatureHex,
        signerPublicKey: signer.sigKeyPair.publicKey,
      }),
      "verifyDekWrapSignature",
    );
    const opened = unwrapResult(
      await unwrapDek({
        recipientKeyPair: server.encKeyPair,
        wrapped: {
          enc: hexBytes(built.wrap.encHex),
          ciphertext: hexBytes(built.wrap.ciphertextHex),
        },
        context: {
          projectId: testProjectId(projectId),
          environmentId: testEnvironmentId("prod"),
          epoch: 1,
          recipientUserId: testUserId("ab".repeat(16)),
        },
      }),
      "unwrapDek",
    );
    expect([...opened]).toEqual([...dek]);
  });
});
