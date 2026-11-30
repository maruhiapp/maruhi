import {
  computeEncPublicKeyDigest,
  computeServerKeyFingerprint,
  computeUserKeyFingerprint,
  computeUserKeyFingerprintFromEncDigest,
  exportEncryptionPrivateSeed,
  exportEncryptionPublicKey,
  exportSigningPrivateSeed,
  exportSigningPublicKey,
  generateDek,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  importEncryptionPrivateSeed,
  importEncryptionPublicKey,
  importSigningKeyPair,
  importSigningPrivateSeed,
  importSigningPublicKey,
  unwrapDek,
  wrapDek,
} from "../../src/index.ts";
import chainVectors from "../../test-vectors/chain-entries.json" with { type: "json" };
import dekWrapVectors from "../../test-vectors/dek-wrap.json" with { type: "json" };
import { testEnvironmentId, testProjectId, testUserId } from "../support/fixture.ts";
import { type CheckResult, Checks, fromHex, importVectorKeyPair, toHex } from "./support.ts";

interface VectorUserKeys {
  readonly enc_sk_seed_hex: string;
  readonly sig_sk_seed_hex: string;
  readonly enc_pub_hex: string;
  readonly enc_pub_digest_hex: string;
  readonly sig_pub_hex: string;
  readonly key_fingerprint_hex: string;
}

const users = chainVectors.keys as Readonly<Record<string, VectorUserKeys>>;

async function fingerprintChecks(c: Checks): Promise<void> {
  for (const [userId, keys] of Object.entries(users)) {
    const fp = await computeUserKeyFingerprint(
      fromHex(keys.enc_pub_hex),
      fromHex(keys.sig_pub_hex),
    );
    c.push(
      `keys: user fingerprint ${userId}`,
      fp.ok && toHex(fp.value) === keys.key_fingerprint_hex,
    );
    const digest = await computeEncPublicKeyDigest(fromHex(keys.enc_pub_hex));
    c.push(
      `keys: enc public key digest ${userId}`,
      digest.ok && toHex(digest.value) === keys.enc_pub_digest_hex,
    );
    const fromDigest = await computeUserKeyFingerprintFromEncDigest(
      fromHex(keys.enc_pub_digest_hex),
      fromHex(keys.sig_pub_hex),
    );
    c.push(
      `keys: user fingerprint from the enc digest ${userId}`,
      fromDigest.ok && toHex(fromDigest.value) === keys.key_fingerprint_hex,
    );
  }

  const server = chainVectors.server_key;
  const serverFp = await computeServerKeyFingerprint(fromHex(server.enc_pub_hex));
  c.push(
    "keys: server fingerprint",
    serverFp.ok && toHex(serverFp.value) === server.key_fingerprint_hex,
  );

  const bad = await computeUserKeyFingerprint(new Uint8Array(32), new Uint8Array(32));
  c.push("keys: fingerprint rejects bad length", !bad.ok && bad.error.kind === "InvalidInput");
  const badDigest = await computeUserKeyFingerprintFromEncDigest(
    new Uint8Array(1216),
    new Uint8Array(32),
  );
  c.push(
    "keys: fingerprint from digest rejects a full key",
    !badDigest.ok && badDigest.error.kind === "InvalidInput",
  );
}

async function seedImportChecks(c: Checks): Promise<void> {
  const serverKeys = dekWrapVectors.server_keypair;
  const imported = await importEncryptionPrivateSeed({ seed: fromHex(serverKeys.skSm_hex) });
  if (!imported.ok) {
    c.push("keys: server keypair from its seed", false, "import failed");
  } else {
    const pub = await exportEncryptionPublicKey(imported.value.publicKey);
    const fp = await computeServerKeyFingerprint(pub);
    c.push("keys: server keypair from its seed", toHex(pub) === serverKeys.pkSm_hex);
    c.push(
      "keys: server fingerprint from the seed's public key",
      fp.ok && toHex(fp.value) === serverKeys.server_key_fingerprint_hex,
    );
    const denied = await exportEncryptionPrivateSeed(imported.value.privateKey);
    c.push(
      "keys: imported private key is non-extractable by default",
      !denied.ok && denied.error.kind === "KeyExportFailed",
    );
  }
  for (const [userId, keys] of Object.entries(users)) {
    const pair = await importEncryptionPrivateSeed({ seed: fromHex(keys.enc_sk_seed_hex) });
    c.push(
      `keys: enc public key recomputed from the seed ${userId}`,
      pair.ok && toHex(await exportEncryptionPublicKey(pair.value.publicKey)) === keys.enc_pub_hex,
    );
    const sig = await importSigningPrivateSeed({ seed: fromHex(keys.sig_sk_seed_hex) });
    c.push(
      `keys: sig public key recomputed from the seed ${userId}`,
      sig.ok && toHex(await exportSigningPublicKey(sig.value.publicKey)) === keys.sig_pub_hex,
    );
  }
  const badSeed = await importEncryptionPrivateSeed({ seed: new Uint8Array(31) });
  c.push(
    "keys: seed import rejects bad length",
    !badSeed.ok && badSeed.error.kind === "InvalidInput",
  );
  const badSigSeed = await importSigningPrivateSeed({ seed: new Uint8Array(31) });
  c.push(
    "keys: signing seed import rejects bad length",
    !badSigSeed.ok && badSigSeed.error.kind === "InvalidInput",
  );
}

async function vectorImportChecks(c: Checks): Promise<void> {
  const owner = users["user-owner-0001"];
  if (owner === undefined) {
    c.push("keys: vector user-owner-0001 present", false);
    return;
  }

  const sigPair = await importSigningKeyPair({
    publicKey: fromHex(owner.sig_pub_hex),
    privateSeed: fromHex(owner.sig_sk_seed_hex),
  });
  const sigRoundtrip =
    sigPair.ok &&
    toHex(await exportSigningPublicKey(sigPair.value.publicKey)) === owner.sig_pub_hex;
  c.push("keys: signing key pair import from seed", sigRoundtrip);

  const encPair = await importVectorKeyPair({
    publicKey: fromHex(owner.enc_pub_hex),
    privateKey: fromHex(owner.enc_sk_seed_hex),
  });
  const encRoundtrip =
    encPair.ok &&
    toHex(await exportEncryptionPublicKey(encPair.value.publicKey)) === owner.enc_pub_hex &&
    encPair.value.privateKey.extractable === false;
  c.push("keys: encryption key pair import (non-extractable)", encRoundtrip);
}

async function generationChecks(c: Checks): Promise<void> {
  const enc = await generateEncryptionKeyPair();
  const encPub = await exportEncryptionPublicKey(enc.publicKey);
  const encImported = await importEncryptionPublicKey(encPub);
  c.push(
    "keys: encryption key pair generate/export/import",
    encPub.length === 1216 && encImported.ok && enc.privateKey.extractable === false,
  );

  const sig = await generateSigningKeyPair();
  const sigPub = await exportSigningPublicKey(sig.publicKey);
  const sigImported = await importSigningPublicKey(sigPub);
  c.push(
    "keys: signing key pair generate/export/import",
    sigPub.length === 32 && sigImported.ok && sig.privateKey.extractable === false,
  );

  const a = generateDek();
  const b = generateDek();
  c.push("keys: DEK is 32 bytes and random", a.length === 32 && toHex(a) !== toHex(b));
}

async function encExportChecks(c: Checks): Promise<void> {
  const enc = await generateEncryptionKeyPair({ extractable: true });
  const encSk = await exportEncryptionPrivateSeed(enc.privateKey);
  const encPub = await exportEncryptionPublicKey(enc.publicKey);
  let encRoundtrip = false;
  if (encSk.ok && encSk.value.length === 32) {
    const reimported = await importVectorKeyPair({
      publicKey: encPub,
      privateKey: encSk.value,
    });
    if (reimported.ok) {
      const dek = generateDek();
      const context = {
        projectId: testProjectId("p".repeat(64)),
        environmentId: testEnvironmentId("env-export-check"),
        epoch: 1,
        recipientUserId: testUserId("user-export-check"),
      };
      const wrapped = await wrapDek({ recipientPublicKey: enc.publicKey, dek, context });
      if (wrapped.ok) {
        const opened = await unwrapDek({
          recipientKeyPair: reimported.value,
          wrapped: wrapped.value,
          context,
        });
        encRoundtrip = opened.ok && toHex(opened.value) === toHex(dek);
      }
    }
  }
  c.push("keys: encryption private key export/import round trip (HPKE open)", encRoundtrip);
}

async function sigExportChecks(c: Checks): Promise<void> {
  const sig = await generateSigningKeyPair({ extractable: true });
  const sigSeed = await exportSigningPrivateSeed(sig.privateKey);
  const sigPub = await exportSigningPublicKey(sig.publicKey);
  let sigRoundtrip = false;
  if (sigSeed.ok && sigSeed.value.length === 32) {
    const reimported = await importSigningKeyPair({
      publicKey: sigPub,
      privateSeed: sigSeed.value,
    });
    if (reimported.ok) {
      const message = new TextEncoder().encode("export-check");
      const signature = new Uint8Array(
        await crypto.subtle.sign("Ed25519", reimported.value.privateKey, message as BufferSource),
      );
      sigRoundtrip = await crypto.subtle.verify(
        "Ed25519",
        sig.publicKey,
        signature as BufferSource,
        message as BufferSource,
      );
    }
  }
  c.push("keys: signing private seed export/import round trip (sign/verify)", sigRoundtrip);
}

async function vectorExportChecks(c: Checks): Promise<void> {
  const ownerKeys = users["user-owner-0001"];
  if (ownerKeys === undefined) {
    c.push("keys: vector user-owner-0001 present for export checks", false);
  } else {
    const encPair = await importVectorKeyPair({
      publicKey: fromHex(ownerKeys.enc_pub_hex),
      privateKey: fromHex(ownerKeys.enc_sk_seed_hex),
      extractable: true,
    });
    const encExported = encPair.ok
      ? await exportEncryptionPrivateSeed(encPair.value.privateKey)
      : null;
    c.push(
      "keys: encryption private key export matches vector",
      encExported !== null &&
        encExported.ok &&
        toHex(encExported.value) === ownerKeys.enc_sk_seed_hex,
    );
    const sigPair = await importSigningKeyPair({
      publicKey: fromHex(ownerKeys.sig_pub_hex),
      privateSeed: fromHex(ownerKeys.sig_sk_seed_hex),
      extractable: true,
    });
    const sigExported = sigPair.ok
      ? await exportSigningPrivateSeed(sigPair.value.privateKey)
      : null;
    c.push(
      "keys: signing private seed export matches vector",
      sigExported !== null &&
        sigExported.ok &&
        toHex(sigExported.value) === ownerKeys.sig_sk_seed_hex,
    );
  }
}

async function lockedExportChecks(c: Checks): Promise<void> {
  const encLocked = await generateEncryptionKeyPair();
  const encDenied = await exportEncryptionPrivateSeed(encLocked.privateKey);
  c.push(
    "keys: non-extractable encryption private key export fails",
    !encDenied.ok && encDenied.error.kind === "KeyExportFailed",
  );
  const sigLocked = await generateSigningKeyPair();
  const sigDenied = await exportSigningPrivateSeed(sigLocked.privateKey);
  c.push(
    "keys: non-extractable signing private key export fails",
    !sigDenied.ok && sigDenied.error.kind === "KeyExportFailed",
  );
}

export async function keysChecks(): Promise<CheckResult[]> {
  const c = new Checks();
  await fingerprintChecks(c);
  await seedImportChecks(c);
  await vectorImportChecks(c);
  await generationChecks(c);
  await encExportChecks(c);
  await sigExportChecks(c);
  await vectorExportChecks(c);
  await lockedExportChecks(c);
  return c.results;
}
