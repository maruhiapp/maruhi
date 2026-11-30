// CRYPTO_SPEC §2 "The Bun shim" (2026-11-30 — temporary). Bun's WebCrypto has ML-KEM-768,
// X25519 and SHA3-256 but neither MLKEM768-X25519 nor cSHAKE256, so `hpke`'s composed X-Wing
// cannot expand a seed there. This entry adds only `cSHAKE256` to `crypto.subtle.digest`,
// computed by the runtime's native SHAKE256: cSHAKE256 with an empty function name and an empty
// customization string is SHAKE256 (FIPS 202 / SP 800-185). It is installed only when the
// runtime does not already accept cSHAKE256, and is deleted once Bun ships cSHAKE256 or
// MLKEM768-X25519. It lives outside packages/crypto/src, which imports nothing runtime-specific.
import { createHash } from "node:crypto";

const NAME = "cshake256";

// FIPS 202 SHAKE256 known answers: the empty message at 256 bits, and "abc" at 768 bits (the
// length X-Wing's seed expansion requests).
const KNOWN_ANSWERS: readonly {
  readonly message: Uint8Array;
  readonly bits: number;
  readonly hex: string;
}[] = [
  {
    message: new Uint8Array(0),
    bits: 256,
    hex: "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
  },
  {
    message: new TextEncoder().encode("abc"),
    bits: 768,
    hex:
      "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739" +
      "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4" +
      "1385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78",
  },
];

export type Cshake256ShimState = "native" | "installed";

export class Cshake256ShimError extends Error {
  override readonly name = "Cshake256ShimError";
}

type Digest = SubtleCrypto["digest"];

interface CshakeParams {
  readonly name: string;
  readonly length?: unknown;
  readonly outputLength?: unknown;
  readonly functionName?: unknown;
  readonly customization?: unknown;
}

function isCshake256(algorithm: unknown): algorithm is CshakeParams {
  return (
    typeof algorithm === "object" &&
    algorithm !== null &&
    typeof (algorithm as { readonly name?: unknown }).name === "string" &&
    (algorithm as { readonly name: string }).name.toLowerCase() === NAME
  );
}

function bytesOf(source: BufferSource): Uint8Array {
  if (source instanceof ArrayBuffer) {
    return new Uint8Array(source);
  }
  return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
}

function isEmptyParameter(value: unknown): boolean {
  if (value === undefined) {
    return true;
  }
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    return value.byteLength === 0;
  }
  return false;
}

function outputBytes(params: CshakeParams): number {
  const lengths = [params.outputLength, params.length].filter((value) => value !== undefined);
  const [bits] = lengths;
  if (
    bits === undefined ||
    typeof bits !== "number" ||
    lengths.some((value) => value !== bits) ||
    !Number.isSafeInteger(bits) ||
    bits <= 0 ||
    bits % 8 !== 0
  ) {
    throw new DOMException(
      "cSHAKE256 needs one output length in bits, a positive multiple of 8",
      "OperationError",
    );
  }
  return bits / 8;
}

function shake256(params: CshakeParams, data: BufferSource): ArrayBuffer {
  if (!isEmptyParameter(params.functionName) || !isEmptyParameter(params.customization)) {
    throw new DOMException(
      "this cSHAKE256 accepts only an empty function name and customization (SHAKE256)",
      "NotSupportedError",
    );
  }
  const digest = createHash("shake256", { outputLength: outputBytes(params) })
    .update(bytesOf(data))
    .digest();
  return new Uint8Array(digest).buffer;
}

async function nativeCshake256(digest: Digest): Promise<boolean> {
  try {
    await digest.call(
      crypto.subtle,
      { name: "cSHAKE256", length: 256, outputLength: 256 } as AlgorithmIdentifier,
      new Uint8Array(0),
    );
    return true;
  } catch {
    return false;
  }
}

async function knownAnswersPass(): Promise<boolean> {
  for (const answer of KNOWN_ANSWERS) {
    const out = new Uint8Array(
      await crypto.subtle.digest(
        {
          name: "cSHAKE256",
          length: answer.bits,
          outputLength: answer.bits,
        } as AlgorithmIdentifier,
        answer.message as BufferSource,
      ),
    );
    const hex = [...out].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (hex !== answer.hex) {
      return false;
    }
  }
  return true;
}

// Install before the first cryptographic call. Returns "native" when the runtime already
// accepts cSHAKE256 (nothing is replaced), "installed" otherwise. Throws when the installed
// shim fails its known-answer check; the caller must then refuse to run.
export async function installCshake256Shim(): Promise<Cshake256ShimState> {
  const original: Digest = crypto.subtle.digest;
  if (await nativeCshake256(original)) {
    return "native";
  }
  const shimmed = function digest(
    this: SubtleCrypto,
    algorithm: AlgorithmIdentifier,
    data: BufferSource,
  ): Promise<ArrayBuffer> {
    if (!isCshake256(algorithm)) {
      return original.call(this, algorithm, data);
    }
    try {
      return Promise.resolve(shake256(algorithm, data));
    } catch (error) {
      return Promise.reject(error);
    }
  };
  Object.defineProperty(crypto.subtle, "digest", {
    value: shimmed,
    configurable: true,
    writable: true,
  });
  if (!(await knownAnswersPass())) {
    Object.defineProperty(crypto.subtle, "digest", {
      value: original,
      configurable: true,
      writable: true,
    });
    throw new Cshake256ShimError("the cSHAKE256 shim failed its FIPS 202 known-answer check");
  }
  return "installed";
}
