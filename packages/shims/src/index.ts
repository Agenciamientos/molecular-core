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
} from './identity/custodial-identity-shim.js';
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
  ClaimHandleRequestSchema,
  CustodyMagicLinkRequestSchema,
  CustodyMagicLinkResponseSchema,
  CustodySaveVaultRequestSchema,
  CustodyVerifyRequestSchema,
  CustodyVerifyResponseSchema,
  CustomDomainSchema,
  DropBoxAckRequestSchema,
  DropBoxPullResponseSchema,
  DropBoxSubmitRequestSchema,
  DropBoxSubmitResponseSchema,
  type HandleResolutionResponse,
  HandleResolutionResponseSchema,
  MediaDeleteRequestSchema,
  MediaUploadCompleteResponseSchema,
  MediaUploadGrantRequestSchema,
  MediaUploadGrantResponseSchema,
  type PinWrappedVault,
  PinWrappedVaultSchema,
  PlanTierSchema,
  PruneRequestSchema,
  PruneResponseSchema,
  QuotaStatusSchema,
  RedeemVoucherRequestSchema,
  type RedeemVoucherResponse,
  RedeemVoucherResponseSchema,
  RegisterSpaceRequestSchema,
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
