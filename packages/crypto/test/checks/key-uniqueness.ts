import type { KeyUniquenessIndex, RegisteredDeviceKeys } from "../../src/index.ts";
import { deviceKeyUniquenessReason, serverKeyUniquenessReason } from "../../src/index.ts";
import keyUniqueness from "../../test-vectors/key-uniqueness.json" with { type: "json" };
import { type CheckResult, Checks } from "./support.ts";

interface VectorDevice {
  readonly label: string;
  readonly key_fingerprint_hex: string;
  readonly enc_pub_hex: string;
  readonly sig_pub_hex: string;
  readonly current: boolean;
}

interface VectorServerKey {
  readonly label: string;
  readonly server_key_fingerprint_hex: string;
  readonly server_enc_pub_hex: string;
  readonly valid: boolean;
}

interface VectorFixture {
  readonly devices: readonly VectorDevice[];
  readonly named_server_keys: readonly VectorServerKey[];
}

type VectorCandidate =
  | {
      readonly kind: "device";
      readonly key_fingerprint_hex: string;
      readonly enc_pub_hex: string;
      readonly sig_pub_hex: string;
    }
  | {
      readonly kind: "server";
      readonly server_key_fingerprint_hex: string;
      readonly server_enc_pub_hex: string;
    };

interface VectorCase {
  readonly name: string;
  readonly fixture: string;
  readonly candidate: VectorCandidate;
  readonly expected_reason: string | null;
}

const fixtures: Readonly<Record<string, VectorFixture>> = keyUniqueness.fixtures;
const cases = keyUniqueness.cases as readonly VectorCase[];

function indexOf(fixture: VectorFixture): KeyUniquenessIndex {
  const current = fixture.devices.filter((device) => device.current);
  return {
    currentEncPubs: new Set(current.map((device) => device.enc_pub_hex)),
    currentSigPubs: new Set(current.map((device) => device.sig_pub_hex)),
    currentFingerprints: new Set(current.map((device) => device.key_fingerprint_hex)),
    registeredKeysByFingerprint: new Map<string, RegisteredDeviceKeys>(
      fixture.devices.map((device) => [
        device.key_fingerprint_hex,
        { encPubHex: device.enc_pub_hex, sigPubHex: device.sig_pub_hex },
      ]),
    ),
    namedServerKeys: new Map(
      fixture.named_server_keys.map((named) => [
        named.server_enc_pub_hex,
        named.server_key_fingerprint_hex,
      ]),
    ),
    namedServerKeysByFingerprint: new Map(
      fixture.named_server_keys.map((named) => [
        named.server_key_fingerprint_hex,
        named.server_enc_pub_hex,
      ]),
    ),
  };
}

function reasonOf(index: KeyUniquenessIndex, candidate: VectorCandidate): string | null {
  return candidate.kind === "device"
    ? deviceKeyUniquenessReason(index, {
        keyFingerprintHex: candidate.key_fingerprint_hex,
        encPubHex: candidate.enc_pub_hex,
        sigPubHex: candidate.sig_pub_hex,
      })
    : serverKeyUniquenessReason(index, {
        serverKeyFingerprintHex: candidate.server_key_fingerprint_hex,
        serverEncPubHex: candidate.server_enc_pub_hex,
      });
}

export function keyUniquenessChecks(): CheckResult[] {
  const c = new Checks();
  for (const uniquenessCase of cases) {
    const fixture = fixtures[uniquenessCase.fixture];
    if (fixture === undefined) {
      c.push(`key-uniqueness ${uniquenessCase.name}: fixture exists`, false);
      continue;
    }
    const reason = reasonOf(indexOf(fixture), uniquenessCase.candidate);
    c.push(
      `key-uniqueness ${uniquenessCase.name}`,
      reason === uniquenessCase.expected_reason,
      `expected ${String(uniquenessCase.expected_reason)}, got ${String(reason)}`,
    );
  }
  return c.results;
}
