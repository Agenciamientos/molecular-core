// HTTP client
export {
  type FetchLike,
  ShimHttpClient,
  type ShimHttpClientOptions,
  ShimHttpError,
} from './http/client.js';

// Identity shims & PIN recovery vault
export {
  CustodialIdentityShim,
  type CustodialIdentityShimOptions,
  type CustodialUnlockCredentials,
  type CustodyVerifyResult,
  RecoveryPinRequiredError,
} from './identity/custodial-identity-shim.js';
export {
  decryptPairingBundleWithPin,
  DEVICE_PAIRING_SCHEMA_URI,
  encodePairingRequestCode,
  encryptPairingBundleWithPin,
  generatePairingPin,
  HttpDevicePairingShim,
  type HttpDevicePairingShimOptions,
  normalizePairingPin,
  parsePairingRequestCode,
} from './identity/http-device-pairing-shim.js';
export {
  HttpRootManifestShim,
  type HttpRootManifestShimOptions,
  type SyncedRootManifest,
} from './identity/http-manifest-shim.js';
export { IndexedDbSeedStorage } from './identity/indexeddb-seed-storage.js';
export { unwrapMnemonicWithPin, wrapMnemonicWithPin } from './identity/pin-vault.js';
export {
  MemorySeedStorage,
  type SeedStorageAdapter,
  SovereignIdentityShim,
  type SovereignIdentityShimOptions,
  type SovereignUnlockCredentials,
} from './identity/sovereign-identity-shim.js';

// Framework-agnostic sync & Web Push runtime helpers
export {
  SyncController,
  type SyncControllerOptions,
  type SyncControllerSnapshot,
  type SyncLifecycleState,
} from './runtime/sync-controller.js';
export {
  registerBrowserWebPush,
  type WebPushRegistrationResult,
} from './runtime/web-push.js';

// WebSocket blind-seeding relay shim
export {
  QuotaExceededError,
  type WebSocketFactory,
  type WebSocketLike,
  WebSocketRelaySyncShim,
  type WebSocketRelaySyncShimOptions,
} from './relay/websocket-relay-sync-shim.js';

// Drop-Box & Web Push shim
export {
  CHAT_INVITE_SCHEMA_URI,
  HttpChatInviteShim,
  type HttpChatInviteShimOptions,
} from './chat/http-chat-invite-shim.js';
export {
  type DropBoxAckSigner,
  HttpDropBoxShim,
  type HttpDropBoxShimOptions,
  submitDropBoxEnvelope,
} from './dropbox/http-dropbox-shim.js';

// Media upload broker shim
export { HttpMediaShim, type HttpMediaShimOptions } from './media/http-media-shim.js';

// Bundle factory
export {
  createWeb2Shims,
  type CreateWeb2ShimsOptions,
  type ShimBundle,
} from './registry.js';

// Shared wire schemas & PoW helpers
export {
  countLeadingZeroBits,
  type PowSolution,
  solvePowChallenge,
  verifyPowChallenge,
} from './wire/pow.js';
export {
  AuthChallengeRequestSchema,
  AuthChallengeResponseSchema,
  AuthVerifyRequestSchema,
  AuthVerifyResponseSchema,
  type BotChallengePayload,
  BotChallengePayloadSchema,
  BufferedDropBoxItemSchema,
  buildAuthChallengeMessage,
  buildDropBoxAckMessage,
  buildWsCapAuthMessage,
  type ChatInvitePayload,
  ChatInvitePayloadSchema,
  ClaimHandleRequestSchema,
  CustodyMagicLinkRequestSchema,
  CustodyMagicLinkResponseSchema,
  CustodySaveVaultRequestSchema,
  CustodyVerifyRequestSchema,
  CustodyVerifyResponseSchema,
  CustomDomainSchema,
  type DevicePairingBundle,
  DevicePairingBundleSchema,
  type DevicePairingRequest,
  DevicePairingRequestSchema,
  DropBoxAckRequestSchema,
  DropBoxPullResponseSchema,
  DropBoxSubmitRequestSchema,
  DropBoxSubmitResponseSchema,
  type GetRootManifestResponse,
  GetRootManifestResponseSchema,
  type HandleResolutionResponse,
  HandleResolutionResponseSchema,
  MAX_EPHEMERAL_PAYLOAD_BASE64_CHARS,
  MAX_ROOT_MANIFEST_CIPHERTEXT_CHARS,
  MediaDeleteRequestSchema,
  MediaUploadCompleteResponseSchema,
  MediaUploadGrantRequestSchema,
  MediaUploadGrantResponseSchema,
  type PinEncryptedPairingPayload,
  PinEncryptedPairingPayloadSchema,
  type PinWrappedVault,
  PinWrappedVaultSchema,
  PlanTierSchema,
  type PollChatInviteResponse,
  PollChatInviteResponseSchema,
  type PollDevicePairingResponse,
  PollDevicePairingResponseSchema,
  PruneRequestSchema,
  PruneResponseSchema,
  type PublishChatInviteRequest,
  PublishChatInviteRequestSchema,
  type PublishChatInviteResponse,
  PublishChatInviteResponseSchema,
  type PublishDevicePairingRequest,
  PublishDevicePairingRequestSchema,
  type PublishDevicePairingResponse,
  PublishDevicePairingResponseSchema,
  type PutRootManifestRequest,
  PutRootManifestRequestSchema,
  type PutRootManifestResponse,
  PutRootManifestResponseSchema,
  QuotaStatusSchema,
  RedeemVoucherRequestSchema,
  type RedeemVoucherResponse,
  RedeemVoucherResponseSchema,
  RegisterSpaceRequestSchema,
  type RootManifestRecordResponse,
  RootManifestRecordResponseSchema,
  type SpaceInfo,
  SpaceInfoSchema,
  SpaceListResponseSchema,
  SubdomainSchema,
  VapidPublicKeyResponseSchema,
  WebPushSubscriptionSchema,
  type WsClientFrame,
  WsClientFrameSchema,
  type WsServerFrame,
  WsServerFrameSchema,
} from './wire/schemas.js';
