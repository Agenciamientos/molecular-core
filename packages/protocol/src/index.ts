// Spec 01 — Identity & Personas
export {
  createPersonaLinkAttestation,
  type PersonaLinkAttestation,
  PersonaLinkAttestationSchema,
  verifyPersonaLinkAttestation,
} from './identity/attestation.js';
export {
  type AuthorRef,
  AuthorRefSchema,
  formatAuthorHandle,
  formatShortDid,
  HandleSlugSchema,
} from './identity/author-ref.js';
export {
  createRootMnemonic,
  deriveBillingAuthKey,
  derivePersonaKeyPair,
  deriveRootManifestEncryptionKey,
  deriveRootManifestSigningKey,
  type Ed25519KeyPair,
  ed25519KeyPairFromPrivateKey,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  hkdfDeriveBytes,
  isValidRootMnemonic,
  mnemonicToRootSeed,
  type X25519KeyPair,
  x25519KeyPairFromPrivateKey,
} from './identity/derivation.js';
export {
  type DeviceSealedPayload,
  DeviceSealedPayloadSchema,
  generateDeviceWrappingKey,
  sealWithDeviceKey,
  unsealWithDeviceKey,
} from './identity/device-keys.js';
export {
  decodeEd25519DidKey,
  encodeEd25519DidKey,
  isValidEd25519DidKey,
} from './identity/did-key.js';
export {
  decryptRootManifest,
  type DeviceRecord,
  DeviceRecordSchema,
  type EncryptedRootManifest,
  EncryptedRootManifestSchema,
  encryptRootManifest,
  type PersonaRecord,
  PersonaRecordSchema,
  type PersonaSpaceRef,
  PersonaSpaceRefSchema,
  type RootManifest,
  RootManifestSchema,
  type SpaceKind,
  SpaceKindSchema,
} from './identity/manifest.js';

// Spec 02 — Spaces, Roles & Capabilities
export {
  buildGroupMemberCapabilities,
  type CapabilityAction,
  CapabilityActionSchema,
  type CapabilityGrant,
  CapabilityGrantSchema,
  type CapabilityToken,
  CapabilityTokenSchema,
  type CapabilityVerificationResult,
  grantCovers,
  type GroupMemberCapabilitiesOptions,
  isPathCoveredByCapabilities,
  issueCapabilityToken,
  roleToCapabilities,
  type SpaceRole,
  SpaceRoleSchema,
  verifyCapabilityChain,
  type VerifyCapabilityOptions,
} from './spaces/capabilities.js';
export {
  type AppVisibility,
  AppVisibilitySchema,
  type ControlEvent,
  ControlEventSchema,
  type ControlEventSignature,
  hashControlEvent,
  type InstalledAppRecord,
  type MaterializedSpaceState,
  replayControlLog,
  signControlEvent,
  type SpaceMemberRecord,
  type UnsignedControlEvent,
} from './spaces/control-log.js';
export {
  type AppRecordContext,
  decryptAppRecord,
  encryptAppRecord,
  type EncryptedAppRecord,
  EncryptedAppRecordSchema,
  generateEpochKey,
  unwrapEpochKey,
  type WrappedEpochKey,
  WrappedEpochKeySchema,
  wrapEpochKeyForRecipient,
} from './spaces/epoch-crypto.js';

// Spec 03 — Generic Encrypted Drop-Box & Public Storefront
export {
  DROPBOX_HPKE_ALG,
  type DropBoxEnvelope,
  DropBoxEnvelopeSchema,
  type DropBoxInnerPayload,
  DropBoxInnerPayloadSchema,
  MAX_DROPBOX_CIPHERTEXT_BYTES,
} from './dropbox/envelope.js';
export { openDropBoxEnvelope, sealDropBoxEnvelope } from './dropbox/hpke.js';
export {
  buildHandleLeaseSigningBytes,
  type HandleLeaseKind,
  HandleLeaseKindSchema,
  type HandleLeaseStatus,
  HandleLeaseStatusSchema,
  type ReservedHandleInfo,
  ReservedHandleInfoSchema,
  type SignedHandleLeasePayload,
  SignedHandleLeasePayloadSchema,
  type SignedHandleLeaseReceipt,
  SignedHandleLeaseReceiptSchema,
  signHandleLeaseReceipt,
  verifyHandleLeaseReceipt,
} from './storefront/handle-lease.js';
export {
  buildSignedPostCommentMessage,
  BusySlotSchema,
  type DayOfWeek,
  DayOfWeekSchema,
  isSafeMediaUrl,
  OpeningHoursSchema,
  POST_COMMENTS_MODES,
  POST_STATUSES,
  type PostCommentsMode,
  PostCommentsModeSchema,
  PostSlugSchema,
  type PostStatus,
  PostStatusSchema,
  RESERVED_POST_SLUGS,
  SafeHttpsUrlSchema,
  type SignedPostCommentPayload,
  type SiteDocument,
  SiteDocumentSchema,
  STOREFRONT_THEME_IDS,
  type StorefrontGalleryPhoto,
  StorefrontGalleryPhotoSchema,
  type StorefrontNavAnchorTarget,
  StorefrontNavAnchorTargetSchema,
  type StorefrontNavItem,
  StorefrontNavItemSchema,
  type StorefrontPostsConfig,
  StorefrontPostsConfigSchema,
  type StorefrontSection,
  type StorefrontSectionKind,
  StorefrontSectionKindSchema,
  StorefrontSectionSchema,
  type StorefrontService,
  StorefrontServiceSchema,
  StorefrontTagSlugSchema,
  type StorefrontThemeId,
  StorefrontThemeIdSchema,
  toSchemaOrgJsonLd,
} from './storefront/site-schema.js';

// Spec 04 — Engine-Agnostic SpaceStore & Removable Shim Contracts
export type {
  BufferedDropBoxItem,
  DropBoxShim,
  IdentityShim,
  IdentityShimMode,
  MediaShim,
  MediaUploadGrant,
  PlanTier,
  QuotaStatus,
  RelaySyncShim,
  UnlockedIdentity,
  WebPushSubscriptionPayload,
} from './interfaces/shims.js';
export type {
  EphemeralChannel,
  ListOptions,
  SpaceChangeEvent,
  SpaceEntry,
  SpaceStore,
  StorageMetrics,
  SyncTransport,
} from './interfaces/space-store.js';

// Utilities
export {
  bytesToUtf8,
  concatBytes,
  fromBase64Url,
  randomBytes,
  sha256,
  sha256Base64Url,
  toBase64Url,
  utf8ToBytes,
} from './utils/bytes.js';
export { canonicalJsonBytes, canonicalJsonStringify } from './utils/canonical-json.js';
export { generateQrMatrix, renderTerminalQr } from './utils/qr-code.js';
export {
  isSafeMarkdownLinkUrl,
  markdownToPlainExcerpt,
  parseSafeMarkdown,
  parseSafeMarkdownInlines,
  renderSafeMarkdownHtml,
  type SafeMarkdownBlock,
  type SafeMarkdownInline,
} from './utils/safe-markdown.js';
