import {
  type CryptoResult,
  decodeHex,
  encodeHex,
  type EncryptionKeyPair,
  exportEncryptionPublicKey,
  importEncryptionPrivateSeed,
} from "../../src/index.ts";

export interface CheckResult {
  readonly name: string;
  readonly ok: boolean;
  readonly detail?: string;
}

export function toHex(bytes: Uint8Array): string {
  return encodeHex(bytes);
}

export function fromHex(s: string): Uint8Array {
  const bytes = decodeHex(s);
  if (bytes === null) {
    throw new Error(`test vector contains malformed hex: ${s.slice(0, 16)}…`);
  }
  return bytes;
}

// A vector key pair is its 32-byte X-Wing seed and the public key the generator computed from it.
// The seed is imported as the only private form (§3), and the recomputed public key must match.
export async function importVectorKeyPair(input: {
  readonly publicKey: Uint8Array;
  readonly privateKey: Uint8Array;
  readonly extractable?: boolean;
}): Promise<CryptoResult<EncryptionKeyPair>> {
  const pair = await importEncryptionPrivateSeed({
    seed: input.privateKey,
    extractable: input.extractable ?? false,
  });
  if (!pair.ok) {
    return pair;
  }
  const publicKey = await exportEncryptionPublicKey(pair.value.publicKey);
  if (encodeHex(publicKey) !== encodeHex(input.publicKey)) {
    return { ok: false, error: { kind: "InvalidInput", field: "vector public key" } };
  }
  return pair;
}

export class Checks {
  readonly results: CheckResult[] = [];

  push(name: string, ok: boolean, detail?: string): void {
    this.results.push({ name, ok, ...(detail === undefined ? {} : { detail }) });
  }
}

export function expectRejectedReason<R extends string>(
  c: Checks,
  name: string,
  rejectedReason: R | undefined,
  expectedReason: string | undefined,
  exercised: Set<R>,
  detail?: string,
): void {
  const rejected = rejectedReason !== undefined && rejectedReason === expectedReason;
  if (rejectedReason !== undefined && rejected) {
    exercised.add(rejectedReason);
  }
  c.push(name, rejected, detail);
}

export function reasonCoverageChecks<R extends string>(
  c: Checks,
  label: string,
  coverage: Record<R, true>,
  exercised: ReadonlySet<R>,
): void {
  for (const reason of Object.keys(coverage) as unknown as readonly R[]) {
    c.push(`${label} reason coverage: ${reason} is exercised by a negative`, exercised.has(reason));
  }
}
