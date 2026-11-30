export interface KeyUniquenessIndex {
  readonly currentEncPubs: ReadonlySet<string>;
  readonly currentSigPubs: ReadonlySet<string>;
  readonly currentFingerprints: ReadonlySet<string>;
  readonly registeredKeysByFingerprint: ReadonlyMap<string, RegisteredDeviceKeys>;
  readonly namedServerKeys: ReadonlyMap<string, string>;
  readonly namedServerKeysByFingerprint: ReadonlyMap<string, string>;
}

export interface RegisteredDeviceKeys {
  readonly encPubHex: string;
  readonly sigPubHex: string;
}

export interface DeviceKeyCandidate extends RegisteredDeviceKeys {
  readonly keyFingerprintHex: string;
}

export interface ServerKeyCandidate {
  readonly serverKeyFingerprintHex: string;
  readonly serverEncPubHex: string;
}

function holdsTakenKey(index: KeyUniquenessIndex, candidate: DeviceKeyCandidate): boolean {
  return (
    index.currentEncPubs.has(candidate.encPubHex) ||
    index.currentSigPubs.has(candidate.sigPubHex) ||
    index.namedServerKeys.has(candidate.encPubHex)
  );
}

function holdsTakenFingerprint(index: KeyUniquenessIndex, candidate: DeviceKeyCandidate): boolean {
  const registered = index.registeredKeysByFingerprint.get(candidate.keyFingerprintHex);
  return (
    (registered !== undefined &&
      (registered.encPubHex !== candidate.encPubHex ||
        registered.sigPubHex !== candidate.sigPubHex)) ||
    index.namedServerKeysByFingerprint.has(candidate.keyFingerprintHex)
  );
}

export function deviceKeyUniquenessReason(
  index: KeyUniquenessIndex,
  candidate: DeviceKeyCandidate,
): "duplicate-member-key" | null {
  return holdsTakenKey(index, candidate) || holdsTakenFingerprint(index, candidate)
    ? "duplicate-member-key"
    : null;
}

export function serverKeyUniquenessReason(
  index: KeyUniquenessIndex,
  candidate: ServerKeyCandidate,
): "duplicate-server-key" | null {
  const named = index.namedServerKeysByFingerprint.get(candidate.serverKeyFingerprintHex);
  return index.currentEncPubs.has(candidate.serverEncPubHex) ||
    index.currentFingerprints.has(candidate.serverKeyFingerprintHex) ||
    (named !== undefined && named !== candidate.serverEncPubHex)
    ? "duplicate-server-key"
    : null;
}
