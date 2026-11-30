import { wrapMasterSecret } from "@maruhi/crypto";
import type { GeneratedIdentity } from "@maruhi/test-kit";
import { testUserId } from "@maruhi/test-kit";
import { Effect, Redacted } from "effect";

import {
  type MasterKeyRecord,
  serializeStoredMasterKey,
  type StoredMasterKey,
} from "../../src/keychain.ts";
import { formatRecoveryCode } from "../../src/reserve.package/recovery-code.ts";
import { importMasterKeys } from "../../src/session.ts";
import { type MockHandler, onEndpoint } from "./server.ts";

export function storedMasterRecord(user: GeneratedIdentity): StoredMasterKey {
  return {
    suite: "maruhi/v2",
    encSkHex: Redacted.make(user.encSkHex),
    sigSkSeedHex: Redacted.make(user.sigSkSeedHex),
  };
}

export function storedReserveRecord(user: GeneratedIdentity): StoredMasterKey {
  return { ...storedMasterRecord(user), kind: "reserve" };
}

export async function ledgerHandlerFor(
  record: StoredMasterKey,
  userId: string,
  secret: Uint8Array,
): Promise<{ handler: MockHandler; code: string }> {
  const wrapped = await wrapMasterSecret({
    recoverySecret: secret,
    userId: testUserId(userId),
    masterSecretBlob: new TextEncoder().encode(serializeStoredMasterKey(record)),
  });
  if (!wrapped.ok) {
    throw new Error("test wrap failed");
  }
  const handler = onEndpoint("auth.recoveryGet", () => ({
    status: 200,
    json: {
      suite: "maruhi/v2",
      nonceHex: Buffer.from(wrapped.value.nonce).toString("hex"),
      ciphertextHex: Buffer.from(wrapped.value.ciphertext).toString("hex"),
      updatedAtMs: 1754006400000,
    },
  }));
  return { handler, code: Redacted.value(formatRecoveryCode(Redacted.make(secret))) };
}

export async function loadedRecord(record: StoredMasterKey): Promise<MasterKeyRecord> {
  const keys = await Effect.runPromise(importMasterKeys(record));
  return keys.record;
}
