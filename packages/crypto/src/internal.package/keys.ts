import type { Key, KeyPair } from "hpke";

import { concatBytes } from "./bytes.ts";
import type { CryptoError, CryptoResult } from "./errors.ts";
import { sha256 } from "./hash.ts";
import { hpkeSuite } from "./hpke.ts";

export type EncryptionKey = Key;

export type EncryptionKeyPair = KeyPair;

export type SigningKeyPair = CryptoKeyPair;

export const ENC_PUBLIC_KEY_BYTES = 1216;
export const HPKE_ENC_BYTES = 1120;
const ENC_SEED_BYTES = 32;
const ENC_PUBLIC_KEY_DIGEST_BYTES = 32;
const ED25519_KEY_BYTES = 32;
const DEK_BYTES = 32;
const FINGERPRINT_BYTES = 16;
const XWING_EXPANDED_BYTES = 96;
const MLKEM_SEED_BYTES = 64;
const X25519_PKCS8_PREFIX = Uint8Array.of(
  0x30,
  0x2e,
  0x02,
  0x01,
  0x00,
  0x30,
  0x05,
  0x06,
  0x03,
  0x2b,
  0x65,
  0x6e,
  0x04,
  0x22,
  0x04,
  0x20,
);
const ED25519_PKCS8_PREFIX = Uint8Array.of(
  0x30,
  0x2e,
  0x02,
  0x01,
  0x00,
  0x30,
  0x05,
  0x06,
  0x03,
  0x2b,
  0x65,
  0x70,
  0x04,
  0x22,
  0x04,
  0x20,
);

type GetPublicKey = (key: CryptoKey, usages: readonly string[]) => Promise<CryptoKey>;

function getPublicKeyOf(key: CryptoKey, usages: readonly string[]): Promise<CryptoKey> {
  const getPublicKey = (crypto.subtle as unknown as { readonly getPublicKey?: GetPublicKey })
    .getPublicKey;
  if (getPublicKey === undefined) {
    return Promise.reject(new Error("SubtleCrypto.getPublicKey is unavailable"));
  }
  return getPublicKey.call(crypto.subtle, key, usages);
}

async function composedXWingPublicKey(seed: Uint8Array): Promise<Uint8Array> {
  const bits = XWING_EXPANDED_BYTES * 8;
  const expanded = new Uint8Array(
    await crypto.subtle.digest(
      { name: "cSHAKE256", length: bits, outputLength: bits } as AlgorithmIdentifier,
      seed as BufferSource,
    ),
  );
  const x25519Pkcs8 = concatBytes(X25519_PKCS8_PREFIX, expanded.subarray(MLKEM_SEED_BYTES));
  try {
    const mlkemPrivate = await crypto.subtle.importKey(
      "raw-seed" as "raw",
      expanded.subarray(0, MLKEM_SEED_BYTES) as BufferSource,
      { name: "ML-KEM-768" },
      false,
      ["decapsulateBits" as KeyUsage],
    );
    const mlkemPublic = await getPublicKeyOf(mlkemPrivate, ["encapsulateBits"]);
    const x25519Private = await crypto.subtle.importKey(
      "pkcs8",
      x25519Pkcs8 as BufferSource,
      "X25519",
      false,
      ["deriveBits"],
    );
    const x25519Public = await getPublicKeyOf(x25519Private, []);
    return concatBytes(
      new Uint8Array(await crypto.subtle.exportKey("raw-public" as "raw", mlkemPublic)),
      new Uint8Array(await crypto.subtle.exportKey("raw", x25519Public)),
    );
  } finally {
    expanded.fill(0);
    x25519Pkcs8.fill(0);
  }
}

async function confirmComposedPublicKey(privateKey: Key, publicKey: Key): Promise<void> {
  const suite = hpkeSuite();
  const { encapsulatedSecret, ciphertext } = await suite.Seal(publicKey, new Uint8Array(0));
  await suite.Open({ privateKey, publicKey }, encapsulatedSecret, ciphertext);
}

async function encryptionPublicKeyOf(privateKey: Key, seed: Uint8Array): Promise<Key> {
  const suite = hpkeSuite();
  if (typeof CryptoKey !== "undefined" && privateKey instanceof CryptoKey) {
    return getPublicKeyOf(privateKey, ["encapsulateBits"]);
  }
  const publicKey = await suite.DeserializePublicKey(await composedXWingPublicKey(seed));
  await confirmComposedPublicKey(privateKey, publicKey);
  return publicKey;
}

function invalidInput(field: string): { readonly ok: false; readonly error: CryptoError } {
  return { ok: false, error: { kind: "InvalidInput", field } };
}

export async function generateEncryptionKeyPair(options?: {
  readonly extractable?: boolean;
}): Promise<EncryptionKeyPair> {
  return hpkeSuite().GenerateKeyPair(options?.extractable ?? false);
}

export async function importEncryptionPrivateSeed(input: {
  readonly seed: Uint8Array;
  readonly extractable?: boolean;
}): Promise<CryptoResult<EncryptionKeyPair>> {
  if (input.seed.length !== ENC_SEED_BYTES) {
    return invalidInput("encryption private seed length");
  }
  try {
    const privateKey = await hpkeSuite().DeserializePrivateKey(
      input.seed,
      input.extractable ?? false,
    );
    const publicKey = await encryptionPublicKeyOf(privateKey, input.seed);
    return { ok: true, value: { privateKey, publicKey } };
  } catch {
    return { ok: false, error: { kind: "KeyImportFailed", key: "encryption-private" } };
  }
}

export async function generateSigningKeyPair(options?: {
  readonly extractable?: boolean;
}): Promise<SigningKeyPair> {
  const pair = await crypto.subtle.generateKey("Ed25519", options?.extractable ?? false, [
    "sign",
    "verify",
  ]);
  return pair as CryptoKeyPair;
}

export async function exportEncryptionPublicKey(key: EncryptionKey): Promise<Uint8Array> {
  return hpkeSuite().SerializePublicKey(key);
}

export async function importEncryptionPublicKey(
  publicKey: Uint8Array,
): Promise<CryptoResult<EncryptionKey>> {
  if (publicKey.length !== ENC_PUBLIC_KEY_BYTES) {
    return invalidInput("encryption public key length");
  }
  try {
    return { ok: true, value: await hpkeSuite().DeserializePublicKey(publicKey) };
  } catch {
    return { ok: false, error: { kind: "KeyImportFailed", key: "encryption-public" } };
  }
}

export async function exportEncryptionPrivateSeed(
  key: EncryptionKey,
): Promise<CryptoResult<Uint8Array>> {
  try {
    const raw = await hpkeSuite().SerializePrivateKey(key);
    if (raw.length !== ENC_SEED_BYTES) {
      return { ok: false, error: { kind: "KeyExportFailed", key: "encryption-private" } };
    }
    return { ok: true, value: raw };
  } catch {
    return { ok: false, error: { kind: "KeyExportFailed", key: "encryption-private" } };
  }
}

export async function exportSigningPublicKey(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey("raw", key));
}

export async function importSigningPublicKey(
  publicKey: Uint8Array,
): Promise<CryptoResult<CryptoKey>> {
  if (publicKey.length !== ED25519_KEY_BYTES) {
    return invalidInput("signing public key length");
  }
  try {
    const key = await crypto.subtle.importKey("raw", publicKey as BufferSource, "Ed25519", true, [
      "verify",
    ]);
    return { ok: true, value: key };
  } catch {
    return { ok: false, error: { kind: "KeyImportFailed", key: "signing-public" } };
  }
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function base64UrlDecode(value: string): Uint8Array | null {
  try {
    const binary = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export async function exportSigningPrivateSeed(key: CryptoKey): Promise<CryptoResult<Uint8Array>> {
  try {
    const jwk = await crypto.subtle.exportKey("jwk", key);
    const seed = typeof jwk.d === "string" ? base64UrlDecode(jwk.d) : null;
    if (seed === null || seed.length !== ED25519_KEY_BYTES) {
      return { ok: false, error: { kind: "KeyExportFailed", key: "signing-private" } };
    }
    return { ok: true, value: seed };
  } catch {
    return { ok: false, error: { kind: "KeyExportFailed", key: "signing-private" } };
  }
}

export async function importSigningPrivateSeed(input: {
  readonly seed: Uint8Array;
  readonly extractable?: boolean;
}): Promise<CryptoResult<SigningKeyPair>> {
  if (input.seed.length !== ED25519_KEY_BYTES) {
    return invalidInput("signing private seed length");
  }
  let publicKey: Uint8Array;
  try {
    const probe = await crypto.subtle.importKey(
      "pkcs8",
      concatBytes(ED25519_PKCS8_PREFIX, input.seed) as BufferSource,
      "Ed25519",
      false,
      ["sign"],
    );
    publicKey = await exportSigningPublicKey(await getPublicKeyOf(probe, ["verify"]));
  } catch {
    return { ok: false, error: { kind: "KeyImportFailed", key: "signing-private" } };
  }
  return importSigningKeyPair({
    publicKey,
    privateSeed: input.seed,
    ...(input.extractable === undefined ? {} : { extractable: input.extractable }),
  });
}

export async function importSigningKeyPair(input: {
  readonly publicKey: Uint8Array;
  readonly privateSeed: Uint8Array;
  readonly extractable?: boolean;
}): Promise<CryptoResult<SigningKeyPair>> {
  if (input.publicKey.length !== ED25519_KEY_BYTES) {
    return invalidInput("signing public key length");
  }
  if (input.privateSeed.length !== ED25519_KEY_BYTES) {
    return invalidInput("signing private seed length");
  }
  const publicKey = await importSigningPublicKey(input.publicKey);
  if (!publicKey.ok) {
    return publicKey;
  }
  try {
    const jwk: JsonWebKey = {
      kty: "OKP",
      crv: "Ed25519",
      x: base64UrlEncode(input.publicKey),
      d: base64UrlEncode(input.privateSeed),
    };
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      "Ed25519",
      input.extractable ?? false,
      ["sign"],
    );
    return { ok: true, value: { publicKey: publicKey.value, privateKey } };
  } catch {
    return { ok: false, error: { kind: "KeyImportFailed", key: "signing-private" } };
  }
}

export async function computeEncPublicKeyDigest(
  encPublicKey: Uint8Array,
): Promise<CryptoResult<Uint8Array>> {
  if (encPublicKey.length !== ENC_PUBLIC_KEY_BYTES) {
    return invalidInput("encryption public key length");
  }
  return { ok: true, value: await sha256(encPublicKey) };
}

export async function computeUserKeyFingerprintFromEncDigest(
  encPublicKeyDigest: Uint8Array,
  sigPublicKey: Uint8Array,
): Promise<CryptoResult<Uint8Array>> {
  if (encPublicKeyDigest.length !== ENC_PUBLIC_KEY_DIGEST_BYTES) {
    return invalidInput("encryption public key digest length");
  }
  if (sigPublicKey.length !== ED25519_KEY_BYTES) {
    return invalidInput("signing public key length");
  }
  const digest = await sha256(concatBytes(encPublicKeyDigest, sigPublicKey));
  return { ok: true, value: digest.slice(0, FINGERPRINT_BYTES) };
}

export async function computeUserKeyFingerprint(
  encPublicKey: Uint8Array,
  sigPublicKey: Uint8Array,
): Promise<CryptoResult<Uint8Array>> {
  const encDigest = await computeEncPublicKeyDigest(encPublicKey);
  if (!encDigest.ok) {
    return encDigest;
  }
  return computeUserKeyFingerprintFromEncDigest(encDigest.value, sigPublicKey);
}

export async function computeServerKeyFingerprint(
  serverEncPublicKey: Uint8Array,
): Promise<CryptoResult<Uint8Array>> {
  if (serverEncPublicKey.length !== ENC_PUBLIC_KEY_BYTES) {
    return invalidInput("server encryption public key length");
  }
  const digest = await sha256(serverEncPublicKey);
  return { ok: true, value: digest.slice(0, FINGERPRINT_BYTES) };
}

export function generateDek(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(DEK_BYTES));
}
