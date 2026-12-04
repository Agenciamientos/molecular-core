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

// WebSocket blind-seeding relay shim & optional WebRTC P2P transport
export {
  DEFAULT_WEBRTC_ICE_SERVERS,
  type RtcDataChannelLike,
  DEFAULT_MAX_WEBRTC_PEERS,
  type RtcIceCandidateInitLike,
  type RtcIceServerConfig,
  type RtcPeerConnectionFactory,
  type RtcPeerConnectionLike,
  type RtcSessionDescriptionInitLike,
  WEBRTC_SIGNAL_TOPIC,
  type WebRtcP2pState,
  type WebRtcP2pStatus,
  WebRtcP2pTransport,
  type WebRtcP2pTransportOptions,
} from './relay/webrtc-p2p-transport.js';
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

// Multi-member Space invites & join handshakes
export {
  deriveInviteHandoffKeys,
  encodeMemberIdentityCard,
  encodePublicGroupInviteUrl,
  encodeSpaceMemberInvite,
  extractInviteSecretFromInput,
  fetchOneClickSpaceInvite,
  GROUP_JOIN_APPROVAL_SCHEMA_URI,
  GROUP_JOIN_REQUEST_SCHEMA_URI,
  type GroupJoinApprovalBody,
  GroupJoinApprovalBodySchema,
  type GroupJoinRequestBody,
  GroupJoinRequestBodySchema,
  type MemberIdentityCard,
  MemberIdentityCardSchema,
  ONE_CLICK_SPACE_INVITE_SCHEMA_URI,
  type OneClickSpaceInviteBundle,
  OneClickSpaceInviteBundleSchema,
  parseMemberIdentityCard,
  parsePublicGroupInviteInput,
  parseSpaceMemberInvite,
  pollGroupJoinApproval,
  type PublicGroupInviteLink,
  PublicGroupInviteLinkSchema,
  publishGroupJoinApproval,
  publishOneClickSpaceInvite,
  type SpaceMemberInvite,
  SpaceMemberInviteSchema,
  submitGroupJoinRequest,
} from './spaces/invites.js';

// Companion Node presence & health status (Stage 12)
export {
  type CompanionNodeStatus,
  CompanionNodeStatusSchema,
  isCompanionNodeOnline,
  NODE_OFFLINE_STALE_MS,
  NODE_STATUS_APP_ID,
  NODE_STATUS_TOPIC,
  type NodeSpaceStatusSummary,
  NodeSpaceStatusSummarySchema,
} from './spaces/node-status.js';

// External App UCAN Delegation SDK (Stage 7)
export {
  type AppAuthorizationGrant,
  AppAuthorizationGrantSchema,
  type AppAuthorizationRequest,
  AppAuthorizationRequestSchema,
  buildVaultAuthorizeUrl,
  encodeVaultErrorFragment,
  encodeVaultGrantFragment,
  ExternalAppCapabilityGrantSchema,
  extractAppIdsFromCaps,
  isAllowedAppRedirectOrigin,
  type ParsedVaultGrantFragment,
  parseVaultAuthorizeParams,
  parseVaultGrantFragment,
} from './app-delegation/vault-delegation.js';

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
  type CustomDomainDnsInstructions,
  CustomDomainDnsInstructionsSchema,
  type CustomDomainResponse,
  CustomDomainResponseSchema,
  CustomDomainSchema,
  type CustomDomainStatus,
  CustomDomainStatusSchema,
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
  SetCustomDomainRequestSchema,
  type SpaceInfo,
  SpaceInfoSchema,
  type SpaceLookupResponse,
  SpaceLookupResponseSchema,
  type SpacePublicMetadata,
  SpacePublicMetadataSchema,
  SpaceListResponseSchema,
  SubdomainSchema,
  VapidPublicKeyResponseSchema,
  WebPushSubscriptionSchema,
  type WsClientFrame,
  WsClientFrameSchema,
  type WsServerFrame,
  WsServerFrameSchema,
} from './wire/schemas.js';
