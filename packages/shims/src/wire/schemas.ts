import {
  CapabilityTokenSchema,
  DropBoxEnvelopeSchema,
  EncryptedRootManifestSchema,
  HandleLeaseKindSchema,
  isValidEd25519DidKey,
  ReservedHandleInfoSchema,
  SignedHandleLeaseReceiptSchema,
  SpaceKindSchema,
  utf8ToBytes,
} from '@molecular/protocol';
import { z } from 'zod';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const PlanTierSchema = z.enum(['free', 'starter', 'pro']);

export const SubdomainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/, {
    message: 'Subdomain must be 3-63 lowercase alphanumeric characters or hyphens.',
  });

export const CustomDomainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .max(253, { message: 'Custom domain must be at most 253 characters.' })
  .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/, {
    message: 'Invalid custom domain format.',
  });

export const CustomDomainStatusSchema = z.enum(['pending', 'verified', 'failed']);
export type CustomDomainStatus = z.infer<typeof CustomDomainStatusSchema>;

export const CustomDomainDnsInstructionsSchema = z.object({
  domain: z.string().min(1),
  cnameTarget: z.string().min(1),
  txtRecordHost: z.string().min(1),
  txtRecordValue: z.string().min(1),
});
export type CustomDomainDnsInstructions = z.infer<typeof CustomDomainDnsInstructionsSchema>;

// --- Canonical Domain-Separated Signing Payloads ---

export function buildAuthChallengeMessage(nonce: string, origin: string): Uint8Array {
  return utf8ToBytes(`molecular/auth-challenge/v1:${nonce}:${origin}`);
}

export function buildDropBoxAckMessage(spaceDid: string, itemId: string): Uint8Array {
  return utf8ToBytes(`molecular/dropbox-ack/v1:${spaceDid}:${itemId}`);
}

export function buildWsCapAuthMessage(
  spaceDid: string,
  nonce: string,
  timestampMs: number,
): Uint8Array {
  return utf8ToBytes(`molecular/ws-cap-auth/v1:${spaceDid}:${nonce}:${timestampMs}`);
}

// --- Sovereign Auth Wire Schemas ---

export const AuthChallengeRequestSchema = z.object({
  authDid: DidKeySchema,
});

export const AuthChallengeResponseSchema = z.object({
  nonce: z.string().min(16).max(128),
  origin: z.string().min(1),
  expiresAt: z.string().datetime(),
});

export const AuthVerifyRequestSchema = z.object({
  authDid: DidKeySchema,
  nonce: z.string().min(16).max(128),
  signature: z.string().min(1),
});

export const AuthVerifyResponseSchema = z.object({
  token: z.string().min(1),
  accountId: z.string().min(1),
  authDid: DidKeySchema,
  mode: z.enum(['sovereign', 'custodial']),
  expiresAt: z.string().datetime(),
});

// --- Custodial / Recovery Vault Wire Schemas ---

export const CustodyMagicLinkRequestSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  locale: z
    .string()
    .trim()
    .regex(/^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$/)
    .max(32)
    .optional(),
});

export const CustodyMagicLinkResponseSchema = z.object({
  sent: z.literal(true),
  expiresAt: z.string().datetime(),
});

export const CustodyVerifyRequestSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  magicToken: z.string().min(16).max(256),
});

export const PinWrappedVaultSchema = z.object({
  kdf: z.literal('PBKDF2-SHA256'),
  iterations: z.number().int().min(100_000).max(2_000_000),
  salt: z.string().min(1),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type PinWrappedVault = z.infer<typeof PinWrappedVaultSchema>;

export const CustodyVerifyResponseSchema = z.object({
  token: z.string().min(1),
  accountId: z.string().min(1),
  authDid: DidKeySchema,
  custodialDid: DidKeySchema,
  expiresAt: z.string().datetime(),
  /** Present when server holds KEK-envelope-encrypted mnemonic directly. */
  mnemonic: z.string().min(1).optional(),
  /** Present when user enabled an additional client-side PIN/passphrase wrap. */
  pinWrappedVault: PinWrappedVaultSchema.optional(),
});

export const CustodySaveVaultRequestSchema = z
  .object({
    mnemonic: z.string().min(1).optional(),
    pinWrappedVault: PinWrappedVaultSchema.optional(),
  })
  .refine((v) => Boolean(v.mnemonic || v.pinWrappedVault), {
    message: 'Either mnemonic or pinWrappedVault must be provided.',
  });

// --- Account, Spaces & Quota Wire Schemas ---

export const QuotaStatusSchema = z.object({
  planTier: PlanTierSchema,
  nvmeUsedBytes: z.number().int().nonnegative(),
  nvmeLimitBytes: z.number().int().positive(),
  s3UsedBytes: z.number().int().nonnegative(),
  s3LimitBytes: z.number().int().positive(),
});

export const RegisterSpaceRequestSchema = z.object({
  spaceDid: DidKeySchema,
  subdomain: SubdomainSchema.optional(),
  kind: SpaceKindSchema.optional(),
  nvmeCapBytes: z.number().int().min(4_096).max(50_000_000).nullable().optional(),
});

export const SpaceInfoSchema = z.object({
  spaceDid: DidKeySchema,
  accountId: z.string().min(1),
  kind: SpaceKindSchema.optional(),
  nvmeCapBytes: z.number().int().positive().nullable().optional(),
  subdomain: z.string().nullable(),
  customDomain: z.string().nullable(),
  customDomainStatus: CustomDomainStatusSchema.nullable().optional(),
  customDomainVerifiedAt: z.string().datetime().nullable().optional(),
  customDomainLastCheckedAt: z.string().datetime().nullable().optional(),
  customDomainLastError: z.string().nullable().optional(),
  customDomainDns: CustomDomainDnsInstructionsSchema.nullable().optional(),
  nvmeUsedBytes: z.number().int().nonnegative(),
  s3UsedBytes: z.number().int().nonnegative(),
  status: z.enum(['active', 'takedown']),
  createdAt: z.string().datetime(),
  reservedHandle: ReservedHandleInfoSchema.nullable().optional(),
  handleLease: SignedHandleLeaseReceiptSchema.nullable().optional(),
});
export type SpaceInfo = z.infer<typeof SpaceInfoSchema>;

export const SpacePublicMetadataSchema = z.object({
  spaceDid: DidKeySchema,
  kind: SpaceKindSchema.optional(),
  subdomain: z.string().nullable(),
  customDomain: z.string().nullable(),
  customDomainStatus: CustomDomainStatusSchema.nullable().optional(),
  status: z.enum(['active', 'takedown']),
});
export type SpacePublicMetadata = z.infer<typeof SpacePublicMetadataSchema>;

export const SpaceLookupResponseSchema = z.union([SpaceInfoSchema, SpacePublicMetadataSchema]);
export type SpaceLookupResponse = z.infer<typeof SpaceLookupResponseSchema>;

export const DeleteSpaceResponseSchema = z.object({
  deleted: z.literal(true),
  spaceDid: DidKeySchema,
  quota: QuotaStatusSchema.nullable().optional(),
});
export type DeleteSpaceResponse = z.infer<typeof DeleteSpaceResponseSchema>;

export const SpaceListResponseSchema = z.object({
  spaces: z.array(SpaceInfoSchema),
});

export const ClaimHandleRequestSchema = z.object({
  handle: SubdomainSchema,
});

export const SetCustomDomainRequestSchema = z.object({
  domain: CustomDomainSchema,
});

export const CustomDomainResponseSchema = z.object({
  space: SpaceInfoSchema,
  dns: CustomDomainDnsInstructionsSchema.nullable(),
  verified: z.boolean(),
  error: z.string().nullable().optional(),
});
export type CustomDomainResponse = z.infer<typeof CustomDomainResponseSchema>;

export const RedeemVoucherRequestSchema = z.object({
  code: z.string().trim().min(6).max(64),
});

export const RedeemVoucherResponseSchema = z.object({
  planTier: PlanTierSchema,
  planExpiresAt: z.string().datetime(),
  quota: QuotaStatusSchema,
});
export type RedeemVoucherResponse = z.infer<typeof RedeemVoucherResponseSchema>;

export const HandleResolutionResponseSchema = z.object({
  handle: z.string().min(1),
  domain: z.string().min(1),
  available: z.boolean(),
  status: z.enum(['available', 'unavailable', 'reserved', 'active', 'grace']),
  kind: HandleLeaseKindSchema.optional(),
  receipt: SignedHandleLeaseReceiptSchema.nullable().optional(),
  spaceDid: DidKeySchema.optional(),
  dropboxPubKey: z.string().min(1).max(128).optional(),
});
export type HandleResolutionResponse = z.infer<typeof HandleResolutionResponseSchema>;

export const PruneRequestSchema = z.object({
  prefix: z.string().startsWith('/').optional(),
});

export const PruneResponseSchema = z.object({
  reclaimedBytes: z.number().int().nonnegative(),
  nvmeUsedBytes: z.number().int().nonnegative(),
  nvmeLimitBytes: z.number().int().positive(),
});

// --- Drop-Box & Web Push Wire Schemas ---

export const BotChallengePayloadSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('turnstile'),
    token: z.string().min(1).max(4096),
  }),
  z.object({
    kind: z.literal('pow'),
    challenge: z.string().min(8).max(128),
    nonce: z.string().min(1).max(64),
    timestamp: z.number().int().positive(),
    difficulty: z.number().int().min(1).max(28),
  }),
  z.object({
    kind: z.literal('none'),
  }),
]);
export type BotChallengePayload = z.infer<typeof BotChallengePayloadSchema>;

export const DropBoxSubmitRequestSchema = z.object({
  envelope: DropBoxEnvelopeSchema,
  botChallenge: BotChallengePayloadSchema.optional(),
});

export const DropBoxSubmitResponseSchema = z.object({
  id: z.string().min(1),
  receivedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
});

export const BufferedDropBoxItemSchema = z.object({
  id: z.string().min(1),
  envelope: DropBoxEnvelopeSchema,
  receivedAt: z.string().datetime(),
});

export const DropBoxPullResponseSchema = z.object({
  items: z.array(BufferedDropBoxItemSchema),
});

export const DropBoxAckRequestSchema = z.object({
  signerDid: DidKeySchema,
  signature: z.string().min(1),
});

export const WebPushSubscriptionSchema = z.object({
  endpoint: z.string().url().refine((u) => u.startsWith('https://'), {
    message: 'Web Push endpoint must use https://.',
  }),
  expirationTime: z.number().nullable().optional(),
  keys: z.object({
    p256dh: z.string().min(1),
    auth: z.string().min(1),
  }),
});

export const VapidPublicKeyResponseSchema = z.object({
  publicKey: z.string().nullable(),
  enabled: z.boolean(),
});

// --- Media Upload Broker Wire Schemas ---

export const MediaUploadGrantRequestSchema = z.object({
  contentType: z.string().min(1).max(128),
  sizeBytes: z.number().int().positive(),
  visibility: z.enum(['public', 'encrypted-blob']).default('public'),
});

export const MediaUploadGrantResponseSchema = z.object({
  uploadUrl: z.string().url(),
  publicUrl: z.string().url(),
  expiresAt: z.string().datetime(),
});

export const MediaUploadCompleteResponseSchema = z.object({
  assetId: z.string().min(1),
  publicUrl: z.string().url(),
  contentType: z.string().min(1),
  sizeBytes: z.number().int().nonnegative(),
  s3UsedBytes: z.number().int().nonnegative(),
  s3LimitBytes: z.number().int().positive(),
});

export const MediaDeleteRequestSchema = z.object({
  publicUrl: z.string().url(),
});

// --- WebSocket Sync Protocol Frames ---

export const MAX_EPHEMERAL_PAYLOAD_BASE64_CHARS = 24_000;

export const WsClientFrameSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('auth'),
    token: z.string().min(1),
    spaceDids: z.array(DidKeySchema).min(1).max(64),
  }),
  z.object({
    type: z.literal('auth_cap'),
    spaceDid: DidKeySchema,
    capability: CapabilityTokenSchema,
    nonce: z.string().min(16).max(128),
    timestampMs: z.number().int().positive(),
    proofSignature: z.string().min(1),
  }),
  z.object({
    type: z.literal('sync_push'),
    spaceDid: DidKeySchema,
    archiveBase64: z.string().min(1),
  }),
  z.object({
    type: z.literal('sync_pull'),
    spaceDid: DidKeySchema,
  }),
  z.object({
    type: z.literal('ephemeral'),
    spaceDid: DidKeySchema,
    topic: z.string().min(1).max(64),
    payloadBase64: z.string().max(MAX_EPHEMERAL_PAYLOAD_BASE64_CHARS),
  }),
]);
export type WsClientFrame = z.infer<typeof WsClientFrameSchema>;

export const WsServerFrameSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('auth_ok'),
    spaceDids: z.array(DidKeySchema),
  }),
  z.object({
    type: z.literal('sync_frame'),
    spaceDid: DidKeySchema,
    archiveBase64: z.string().min(1),
  }),
  z.object({
    type: z.literal('sync_ack'),
    spaceDid: DidKeySchema,
    nvmeUsedBytes: z.number().int().nonnegative(),
    nvmeLimitBytes: z.number().int().positive(),
  }),
  z.object({
    type: z.literal('ephemeral'),
    spaceDid: DidKeySchema,
    senderDid: DidKeySchema,
    topic: z.string().min(1).max(64),
    payloadBase64: z.string().max(MAX_EPHEMERAL_PAYLOAD_BASE64_CHARS),
  }),
  z.object({
    type: z.literal('quota_exceeded'),
    spaceDid: DidKeySchema,
    nvmeUsedBytes: z.number().int().nonnegative(),
    nvmeLimitBytes: z.number().int().positive(),
    requiredBytes: z.number().int().nonnegative(),
  }),
  z.object({
    type: z.literal('error'),
    code: z.string().min(1),
    message: z.string().min(1),
  }),
]);
export type WsServerFrame = z.infer<typeof WsServerFrameSchema>;

// --- Encrypted RootManifest Sync Wire Schemas (Spec 01 §5) ---

export const MAX_ROOT_MANIFEST_CIPHERTEXT_CHARS = 96_000;

export const RootManifestRecordResponseSchema = z.object({
  revision: z.number().int().min(1),
  encryptedManifest: EncryptedRootManifestSchema,
  updatedAt: z.string().datetime(),
});
export type RootManifestRecordResponse = z.infer<typeof RootManifestRecordResponseSchema>;

export const GetRootManifestResponseSchema = z.object({
  manifest: RootManifestRecordResponseSchema.nullable(),
});
export type GetRootManifestResponse = z.infer<typeof GetRootManifestResponseSchema>;

export const PutRootManifestRequestSchema = z.object({
  /** Optimistic concurrency token: 0 when creating for the first time, or the last known revision. */
  expectedRevision: z.number().int().nonnegative(),
  encryptedManifest: EncryptedRootManifestSchema.refine(
    (m) => m.ciphertext.length <= MAX_ROOT_MANIFEST_CIPHERTEXT_CHARS,
    { message: 'Encrypted RootManifest exceeds maximum allowed size.' },
  ),
});
export type PutRootManifestRequest = z.infer<typeof PutRootManifestRequestSchema>;

export const PutRootManifestResponseSchema = z.object({
  revision: z.number().int().min(1),
  updatedAt: z.string().datetime(),
});
export type PutRootManifestResponse = z.infer<typeof PutRootManifestResponseSchema>;

// --- Transient Blind Chat Invite Handoff Wire Schemas (Stage 6) ---

export const ChatInvitePayloadSchema = z.object({
  spaceDid: DidKeySchema,
  businessName: z.string().min(1).max(160),
  capability: CapabilityTokenSchema,
  createdAt: z.string().datetime(),
});
export type ChatInvitePayload = z.infer<typeof ChatInvitePayloadSchema>;

export const PublishChatInviteRequestSchema = z.object({
  replyToken: z.string().min(16).max(128),
  spaceDid: DidKeySchema,
  encryptedInvite: DropBoxEnvelopeSchema,
  ttlSeconds: z.number().int().min(60).max(7 * 24 * 3600).optional(),
});
export type PublishChatInviteRequest = z.infer<typeof PublishChatInviteRequestSchema>;

export const PublishChatInviteResponseSchema = z.object({
  ok: z.literal(true),
  expiresAt: z.string().datetime(),
});
export type PublishChatInviteResponse = z.infer<typeof PublishChatInviteResponseSchema>;

export const PollChatInviteResponseSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('pending'),
  }),
  z.object({
    status: z.literal('ready'),
    encryptedInvite: DropBoxEnvelopeSchema,
    expiresAt: z.string().datetime(),
  }),
]);
export type PollChatInviteResponse = z.infer<typeof PollChatInviteResponseSchema>;

// --- Transient Blind Multi-Device Pairing Handoff Wire Schemas (Stage 6.4a) ---

export const DevicePairingRequestSchema = z.object({
  v: z.literal(1),
  /** One-time high-entropy pairing token (base64url). */
  t: z.string().min(16).max(128),
  /** New device's Ed25519 did:key. */
  d: DidKeySchema,
  /** New device's ephemeral X25519 public key (base64url). */
  x: z.string().min(32).max(128),
  /** Human-readable device label. */
  l: z.string().min(1).max(120),
  /** Requested pairing scope ('full' for browsers, 'companion-node' for scoped CLI nodes). */
  s: z.enum(['full', 'companion-node']).optional(),
});
export type DevicePairingRequest = z.infer<typeof DevicePairingRequestSchema>;

export const PinEncryptedPairingPayloadSchema = z.object({
  kdf: z.literal('PBKDF2-SHA256'),
  iterations: z.number().int().min(100_000),
  salt: z.string().min(1),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type PinEncryptedPairingPayload = z.infer<typeof PinEncryptedPairingPayloadSchema>;

export const DevicePairingBundleSchema = z.object({
  mode: z.enum(['custodial', 'sovereign-local']),
  spaceDid: DidKeySchema,
  stewardDid: DidKeySchema,
  stewardX25519PubKey: z.string().min(1),
  subdomain: z.string().nullable(),
  billingAuthPrivateKey: z.string().min(1).optional(),
  rootManifestEncryptionKey: z.string().min(1),
  dropboxPrivateKey: z.string().min(1).optional(),
  capability: CapabilityTokenSchema.optional(),
  historicalEpochKeys: z.record(z.string(), z.string().min(1)),
  createdAt: z.string().datetime(),
});
export type DevicePairingBundle = z.infer<typeof DevicePairingBundleSchema>;

export const PublishDevicePairingRequestSchema = z.object({
  pairingToken: z.string().min(16).max(128),
  spaceDid: DidKeySchema,
  encryptedBundle: DropBoxEnvelopeSchema,
  ttlSeconds: z.number().int().min(30).max(300).optional(),
});
export type PublishDevicePairingRequest = z.infer<typeof PublishDevicePairingRequestSchema>;

export const PublishDevicePairingResponseSchema = z.object({
  ok: z.literal(true),
  expiresAt: z.string().datetime(),
});
export type PublishDevicePairingResponse = z.infer<typeof PublishDevicePairingResponseSchema>;

export const PollDevicePairingResponseSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('pending'),
  }),
  z.object({
    status: z.literal('ready'),
    encryptedBundle: DropBoxEnvelopeSchema,
    expiresAt: z.string().datetime(),
  }),
]);
export type PollDevicePairingResponse = z.infer<typeof PollDevicePairingResponseSchema>;
