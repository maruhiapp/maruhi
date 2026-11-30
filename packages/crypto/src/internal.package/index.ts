export { decodeHex, encodeHex } from "./bytes.ts";
export {
  canonicalChainEntryBytes,
  canonicalChainPayloadBytes,
  canonicalChainSignedBytes,
  computeChainEntryHash,
} from "./chain-canonical.ts";
export {
  type ChainDevice,
  type DeviceCap,
  type EffectivePermission,
  effectivePermissionOf,
  soleDeviceOf,
} from "./chain-device.ts";
export {
  type ChainHistoryIndex,
  type CheckpointTupleLookup,
  type DeviceStateAtSeq,
  type EnvironmentStateAtSeq,
  type MemberStateAtSeq,
} from "./chain-history.ts";
export { signChainEntry } from "./chain-sign.ts";
export {
  type AddDevicePayload,
  type AddMemberPayload,
  APPROVAL_TARGET_OPS,
  type ApprovalPolicy,
  type ApprovalTargetOp,
  type ApprovalVote,
  type ApprovePayload,
  type ChainActor,
  type ChainEntry,
  type ChainMember,
  type ChainOp,
  type ChainOperation,
  type ChainState,
  type ChangeRolePayload,
  type CheckpointEnvironmentEntry,
  type CheckpointPayload,
  type CreateEnvironmentPayload,
  type DeleteEnvironmentPayload,
  type EnvironmentChainState,
  type EnvironmentCheckpointState,
  type GenesisPayload,
  type GrantServerPayload,
  type LeaseClaimConstraint,
  type LeasePolicyIssuer,
  type PendingProposal,
  type ProposableOperation,
  type ProposePayload,
  type RemoveMemberPayload,
  type RevokeDevicePayload,
  type RevokeServerPayload,
  type Role,
  type RotateEpochPayload,
  type ServerGrant,
  type SetApprovalPolicyPayload,
  type EnvironmentId,
  type KeyFingerprintHex,
  type ProjectId,
  type UnsignedChainEntry,
  type UserId,
  type VariableId,
  type WithdrawPayload,
} from "./chain-types.ts";
export {
  ALL_SCOPE,
  MAX_SCOPE_ENVIRONMENTS,
  type MemberScope,
  memberScopeOf,
  type ScopeKind,
  type ScopePayloadFields,
  scopeIncludesEnvironment,
  scopePayloadFieldsOf,
} from "./member-scope.ts";
export {
  approvalSignersOf,
  isApprovalTarget,
  isApprovalTargetOp,
  ownerVotersOf,
  verifyChain,
  verifyChainWithHistory,
} from "./chain-verify.ts";
export {
  computeEnvValuesDigest,
  type EnvValuesDigestEntry,
  type EnvValuesDigestSource,
  selectEnvValuesDigestEntries,
} from "./values-digest.ts";
export {
  deviceReceivesEnvironment,
  type MemberDevice,
  type ProposalRecipient,
  proposalRecipientsOf,
  type WrapRecipient,
  wrapRecipientsOf,
} from "./recipient-set.ts";
export {
  type DeviceKeyCandidate,
  deviceKeyUniquenessReason,
  type KeyUniquenessIndex,
  type RegisteredDeviceKeys,
  type ServerKeyCandidate,
  serverKeyUniquenessReason,
} from "./key-uniqueness.ts";
export { XWING_KNOWN_ANSWER, xwingKnownAnswerHolds } from "./xwing-self-test.ts";
export { type AuditHeadRow, computeAuditHeadHash, computeAuditRowDigest } from "./audit-head.ts";
export {
  buildDekCommitmentBytes,
  computeDekCommitment,
  type DekCommitmentContext,
  verifyDekCommitment,
} from "./dek-commitment.ts";
export {
  buildDekWrapInfo,
  type DekWrapContext,
  unwrapDek,
  wrapDek,
  type WrappedDek,
} from "./dek-wrap.ts";
export {
  buildDekWrapSignatureBytes,
  type DekWrapSignatureContext,
  signDekWrap,
  verifyDekWrapSignature,
} from "./dek-wrap-sign.ts";
export {
  buildInviteAcceptSignedBytes,
  type InviteAcceptSignatureContext,
  signInviteAccept,
  signInviteLink,
  verifyInviteAcceptSignature,
  verifyInviteLinkSignature,
} from "./invite-accept-sign.ts";
export {
  buildInviteIssueSignedBytes,
  deriveInviteLinkKeyPair,
  encodeOpenSshEd25519PublicKey,
  generateInviteLinkSeed,
  INVITE_LINK_SEED_BYTES,
  type InviteIssueContext,
  type InviteLinkKeyPair,
  parseOpenSshEd25519PublicKey,
  signInviteIssue,
  verifyInviteIssueSignature,
} from "./invite-link.ts";
export {
  buildLeaseClaimsBytes,
  buildLeaseWrapInfo,
  computeLeaseClaimsDigest,
  type LeaseClaims,
  type LeaseWrapContext,
  unwrapLeaseDek,
  wrapLeaseDek,
} from "./lease-wrap.ts";
export {
  buildSealedValueInfo,
  isProposalId,
  MAX_SEALED_VALUE_BYTES,
  openProposedValue,
  PROPOSAL_ID_BYTES,
  type SealedValue,
  type SealedValueContext,
  sealProposedValue,
} from "./sealed-value.ts";
export {
  generateRecoverySecret,
  unwrapMasterSecret,
  type WrappedMasterSecret,
  wrapMasterSecret,
} from "./recovery.ts";
export {
  buildGuardianWrapInfo,
  buildHandoffWrapInfo,
  buildMasterWrapAad,
  computeHandoffRequestId,
  decodeHandoffCode,
  derivePasskeyKek,
  encodeHandoffCode,
  generateMasterWrapKek,
  type GuardianMode,
  type GuardianWrapContext,
  type HandoffWrapContext,
  joinGuardianShares,
  type MasterWrapContext,
  type MasterWrapKind,
  openGuardianShare,
  openHandoffValue,
  sealGuardianShare,
  sealHandoffValue,
  verifyHandoffEphemeralKey,
  splitGuardianKek,
  unwrapMasterBlob,
  wrapMasterBlob,
} from "./master-wrap.ts";
export { SUITE_ID } from "./suite.ts";
export {
  buildVariableAad,
  decryptVariable,
  type EncryptedVariable,
  encryptVariable,
  type VariableContext,
} from "./variable.ts";
export { encodeLengthPrefixed, type LengthPrefixedField } from "./encoding.ts";
export {
  type AeadOperation,
  type AttestationInvalidReason,
  type ChainInvalidReason,
  type CryptoError,
  type CryptoResult,
  type ManifestInvalidReason,
  type MetaInvalidReason,
  type ValueInvalidReason,
} from "./errors.ts";
export {
  buildHeadAttestationSignedBytes,
  computeHeadAttestationSignedBytesHash,
  type DistributedHeadAttestationInput,
  type HeadAttestationContext,
  signHeadAttestation,
  verifyDistributedHeadAttestation,
  verifyHeadAttestationSignature,
} from "./head-attestation.ts";
export {
  buildEnvManifestSignedBytes,
  computeEnvManifestSignedBytesHash,
  computeVariablesDigest,
  type EnvManifestContext,
  manifestContextInvalidField,
  signEnvManifest,
  type VariablesDigestEntry,
  verifyEnvManifestSignature,
} from "./manifest-sign.ts";
export {
  type DistributedEnvManifestInput,
  type EnvManifestEnvMeta,
  type EnvManifestPredecessor,
  verifyDistributedEnvManifest,
} from "./manifest-verify.ts";
export {
  buildMetaSignedBytes,
  computeMetaSignedBytesHash,
  metaLayoutVersionOf,
  type MetaStatementContext,
  type MetaStatementStatus,
  type MetaStatementTarget,
  type MetaVariableSchema,
  type MetaVarType,
  signMetaStatement,
  isMetaMaxAgeDays,
  MAX_META_MAX_AGE_DAYS,
  SUPPORTED_META_LAYOUT_VERSIONS,
  verifyMetaStatementSignature,
} from "./meta-sign.ts";
export {
  type DistributedMetaStatementInput,
  type MetaPredecessor,
  verifyDistributedMetaStatement,
} from "./meta-verify.ts";
export {
  buildValueSignedBytes,
  computeValueSignedBytesHash,
  signValue,
  type ValueSignatureContext,
  verifyValueSignature,
} from "./value-sign.ts";
export {
  type DistributedValueInput,
  type ValuePredecessor,
  verifyDistributedValue,
} from "./value-verify.ts";
export { BIP39_ENGLISH_WORDS } from "./bip39-english.ts";
export { FINGERPRINT_WORD_COUNT, fingerprintToWords } from "./fingerprint-words.ts";
export {
  computeServerKeyFingerprint,
  computeEncPublicKeyDigest,
  computeUserKeyFingerprint,
  computeUserKeyFingerprintFromEncDigest,
  ENC_PUBLIC_KEY_BYTES,
  type EncryptionKey,
  type EncryptionKeyPair,
  exportEncryptionPrivateSeed,
  exportEncryptionPublicKey,
  exportSigningPrivateSeed,
  exportSigningPublicKey,
  generateDek,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  HPKE_ENC_BYTES,
  importEncryptionPrivateSeed,
  importEncryptionPublicKey,
  importSigningKeyPair,
  importSigningPrivateSeed,
  importSigningPublicKey,
  type SigningKeyPair,
} from "./keys.ts";
