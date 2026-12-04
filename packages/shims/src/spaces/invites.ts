import {
  type AuthorRef,
  AuthorRefSchema,
  bytesToUtf8,
  type CapabilityToken,
  CapabilityTokenSchema,
  DropBoxEnvelopeSchema,
  fromBase64Url,
  isValidEd25519DidKey,
  openDropBoxEnvelope,
  randomBytes,
  sealDropBoxEnvelope,
  type SpaceRole,
  SpaceRoleSchema,
  toBase64Url,
  utf8ToBytes,
  type X25519KeyPair,
} from '@molecular/protocol';
import { x25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import type { ShimHttpClient } from '../http/client.js';
import { solvePowChallenge } from '../wire/pow.js';
import {
  DropBoxSubmitResponseSchema,
  PollChatInviteResponseSchema,
  PublishChatInviteResponseSchema,
} from '../wire/schemas.js';

export const ONE_CLICK_SPACE_INVITE_SCHEMA_URI =
  'https://molecular.spec/v1/space-invite-bundle';
export const GROUP_JOIN_REQUEST_SCHEMA_URI =
  'https://molecular.spec/v1/group-join-request';
export const GROUP_JOIN_APPROVAL_SCHEMA_URI =
  'https://molecular.spec/v1/group-join-approval';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Must be a valid Ed25519 did:key identifier.',
});

export const MemberIdentityCardSchema = z.object({
  type: z.literal('molecular/member-card/v1'),
  did: DidKeySchema,
  x25519PubKey: z.string().min(32).max(128),
  label: z.string().min(1).max(120).optional(),
});
export type MemberIdentityCard = z.infer<typeof MemberIdentityCardSchema>;

export const SpaceMemberInviteSchema = z.object({
  type: z.literal('molecular/space-invite/v1'),
  spaceDid: DidKeySchema,
  label: z.string().min(1).max(120),
  role: SpaceRoleSchema,
  capability: CapabilityTokenSchema,
  /** Optional historical epoch keys (`epochId -> base64url(32-byte key)`) for reading pre-join records. */
  historicalEpochKeys: z.record(z.string(), z.string().min(1)).optional(),
  issuedAt: z.string().datetime(),
});
export type SpaceMemberInvite = z.infer<typeof SpaceMemberInviteSchema>;

export const OneClickSpaceInviteBundleSchema = z.object({
  spaceDid: DidKeySchema,
  label: z.string().min(1).max(120),
  role: SpaceRoleSchema,
  capability: CapabilityTokenSchema,
  inviteSignPrivateKey: z.string().min(1),
  inviteX25519PrivateKey: z.string().min(1),
  /** Optional historical epoch keys (`epochId -> base64url(32-byte key)`) for reading pre-join records. */
  historicalEpochKeys: z.record(z.string(), z.string().min(1)).optional(),
  issuedAt: z.string().datetime(),
});
export type OneClickSpaceInviteBundle = z.infer<typeof OneClickSpaceInviteBundleSchema>;

export const PublicGroupInviteLinkSchema = z.object({
  v: z.literal(1),
  /** Group Space DID. */
  s: DidKeySchema,
  /** Group Space public X25519 Drop-Box key (base64url). */
  k: z.string().min(32).max(128),
  /** Group display label. */
  l: z.string().min(1).max(80),
  /** Suggested role for the join request. */
  r: SpaceRoleSchema,
});
export type PublicGroupInviteLink = z.infer<typeof PublicGroupInviteLinkSchema>;

export const GroupJoinRequestBodySchema = z.object({
  requesterDid: DidKeySchema,
  requesterX25519PubKey: z.string().min(32).max(128),
  requesterName: z.string().min(1).max(120),
  requesterAuthor: AuthorRefSchema.optional(),
  note: z.string().max(300).optional(),
  requestedRole: SpaceRoleSchema,
  replyToken: z.string().min(16).max(128),
  requestedAt: z.string().datetime(),
});
export type GroupJoinRequestBody = z.infer<typeof GroupJoinRequestBodySchema>;

export const GroupJoinApprovalBodySchema = z.object({
  spaceDid: DidKeySchema,
  label: z.string().min(1).max(120),
  role: SpaceRoleSchema,
  capability: CapabilityTokenSchema,
  /** Optional historical epoch keys (`epochId -> base64url(32-byte key)`) for reading pre-join records. */
  historicalEpochKeys: z.record(z.string(), z.string().min(1)).optional(),
  /** Optional Space Drop-Box X25519 private key (base64url) granted to stewards or members with `dropbox/decrypt`. */
  dropboxPrivateKey: z.string().min(1).optional(),
  approvedAt: z.string().datetime(),
});
export type GroupJoinApprovalBody = z.infer<typeof GroupJoinApprovalBodySchema>;

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const bytes = utf8ToBytes(input);
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
  );
  return new Uint8Array(digest);
}

/**
 * Deterministically derives a server lookup `replyToken` and an ephemeral X25519
 * keypair from a 32-byte `inviteSecret` held strictly in the URL `#fragment`.
 * The server never sees `inviteSecret` or the X25519 private key.
 */
export async function deriveInviteHandoffKeys(inviteSecret: string): Promise<{
  replyToken: string;
  handoffX25519PrivateKey: Uint8Array;
  handoffX25519PublicKey: Uint8Array;
}> {
  const trimmed = inviteSecret.trim();
  if (trimmed.length < 24 || trimmed.length > 128) {
    throw new Error('Invalid invite link secret.');
  }
  const [tokenBytes, keyBytes] = await Promise.all([
    sha256Bytes(`molecular/space-invite/token/v1:${trimmed}`),
    sha256Bytes(`molecular/space-invite/key/v1:${trimmed}`),
  ]);
  return {
    replyToken: toBase64Url(tokenBytes),
    handoffX25519PrivateKey: keyBytes,
    handoffX25519PublicKey: x25519.getPublicKey(keyBytes),
  };
}

/**
 * Extracts a 1-click invite secret from a full `/join#<secret>` URL, a `#<secret>`
 * fragment, or a raw base64url secret string. Returns `null` if input is a `mol-invite:` code.
 */
export function extractInviteSecretFromInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('mol-invite:') || trimmed.startsWith('{') || trimmed.includes('#invite=')) {
    return null;
  }
  const joinHashIdx = trimmed.indexOf('/join#');
  if (joinHashIdx !== -1) {
    const secret = trimmed.slice(joinHashIdx + '/join#'.length).split('&')[0]?.trim() ?? '';
    return secret.length >= 24 ? secret : null;
  }
  if (trimmed.startsWith('#')) {
    const secret = trimmed.slice(1).split('&')[0]?.trim() ?? '';
    return secret.length >= 24 ? secret : null;
  }
  if (/^[A-Za-z0-9_-]{32,64}={0,2}$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

/**
 * Seals a 1-click Space invite bundle into a zero-knowledge HPKE handoff stored
 * on `/api/v1/chat-invites` and returns the short `/join#<secret>` URL.
 */
export async function publishOneClickSpaceInvite(options: {
  httpClient: ShimHttpClient;
  bundle: OneClickSpaceInviteBundle;
  senderDid: string;
  origin: string;
  ttlSeconds?: number;
}): Promise<{ inviteUrl: string; inviteSecret: string; expiresAt: string }> {
  const validated = OneClickSpaceInviteBundleSchema.parse(options.bundle);
  const inviteSecret = toBase64Url(randomBytes(32));
  const { replyToken, handoffX25519PublicKey } = await deriveInviteHandoffKeys(inviteSecret);

  const encryptedInvite = await sealDropBoxEnvelope({
    spaceDid: validated.spaceDid,
    recipientX25519PublicKey: handoffX25519PublicKey,
    payload: {
      appId: 'space-invite',
      schema: ONE_CLICK_SPACE_INVITE_SCHEMA_URI,
      senderDid: options.senderDid,
      body: validated,
    },
  });

  const res = await options.httpClient.requestJson(
    'POST',
    '/api/v1/chat-invites',
    PublishChatInviteResponseSchema,
    {
      body: {
        replyToken,
        spaceDid: validated.spaceDid,
        encryptedInvite,
        ttlSeconds: options.ttlSeconds ?? 7 * 24 * 3600,
      },
    },
  );

  const normalizedOrigin = options.origin.replace(/\/+$/, '');
  return {
    inviteUrl: `${normalizedOrigin}/join#${inviteSecret}`,
    inviteSecret,
    expiresAt: res.expiresAt,
  };
}

/**
 * Fetches and HPKE-decrypts a 1-click Space invite bundle using the `#<secret>` fragment.
 */
export async function fetchOneClickSpaceInvite(options: {
  httpClient: ShimHttpClient;
  inviteSecret: string;
}): Promise<OneClickSpaceInviteBundle> {
  const { replyToken, handoffX25519PrivateKey } = await deriveInviteHandoffKeys(
    options.inviteSecret,
  );
  const res = await options.httpClient.requestJson(
    'GET',
    `/api/v1/chat-invites/${encodeURIComponent(replyToken)}`,
    PollChatInviteResponseSchema,
    { authenticated: false },
  );
  if (res.status !== 'ready') {
    throw new Error('This invite link has expired or could not be found.');
  }
  const opened = await openDropBoxEnvelope({
    envelope: res.encryptedInvite,
    expectedSpaceDid: res.encryptedInvite.spaceDid,
    recipientX25519PrivateKey: handoffX25519PrivateKey,
  });
  if (
    opened.appId !== 'space-invite' ||
    opened.schema !== ONE_CLICK_SPACE_INVITE_SCHEMA_URI
  ) {
    throw new Error('Unexpected space invite payload.');
  }
  const bundle = OneClickSpaceInviteBundleSchema.parse(opened.body);
  if (bundle.spaceDid !== res.encryptedInvite.spaceDid) {
    throw new Error('Space invite DID mismatch.');
  }
  return bundle;
}

export function encodeMemberIdentityCard(card: Omit<MemberIdentityCard, 'type'>): string {
  const validated = MemberIdentityCardSchema.parse({
    type: 'molecular/member-card/v1',
    ...card,
  });
  return `mol-member:${toBase64Url(utf8ToBytes(JSON.stringify(validated)))}`;
}

export function parseMemberIdentityCard(raw: string): MemberIdentityCard {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Member card is empty.');
  }

  if (trimmed.startsWith('{')) {
    const parsed: unknown = JSON.parse(trimmed);
    const obj = parsed as Record<string, unknown>;
    return MemberIdentityCardSchema.parse({
      type: 'molecular/member-card/v1',
      ...obj,
    });
  }

  const encoded = trimmed.startsWith('mol-member:')
    ? trimmed.slice('mol-member:'.length).trim()
    : trimmed;

  const json: unknown = JSON.parse(bytesToUtf8(fromBase64Url(encoded)));
  return MemberIdentityCardSchema.parse(json);
}

export function encodeSpaceMemberInvite(invite: Omit<SpaceMemberInvite, 'type'>): string {
  const validated = SpaceMemberInviteSchema.parse({
    type: 'molecular/space-invite/v1',
    ...invite,
  });
  return `mol-invite:${toBase64Url(utf8ToBytes(JSON.stringify(validated)))}`;
}

export function parseSpaceMemberInvite(raw: string): SpaceMemberInvite {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Space invite code is empty.');
  }

  if (trimmed.startsWith('{')) {
    const parsed: unknown = JSON.parse(trimmed);
    return SpaceMemberInviteSchema.parse(parsed);
  }

  let encoded = trimmed;
  const hashIdx = trimmed.indexOf('#invite=');
  if (hashIdx !== -1) {
    encoded = trimmed.slice(hashIdx + '#invite='.length).split('&')[0] ?? '';
  } else if (trimmed.startsWith('mol-invite:')) {
    encoded = trimmed.slice('mol-invite:'.length);
  }

  const json: unknown = JSON.parse(bytesToUtf8(fromBase64Url(encoded.trim())));
  return SpaceMemberInviteSchema.parse(json);
}

export function encodePublicGroupInviteUrl(
  origin: string,
  data: Omit<PublicGroupInviteLink, 'v'>,
): string {
  const validated = PublicGroupInviteLinkSchema.parse({
    v: 1,
    s: data.s,
    k: data.k,
    l: data.l.slice(0, 80),
    r: data.r,
  });
  const encoded = toBase64Url(utf8ToBytes(JSON.stringify(validated)));
  return `${origin.replace(/\/+$/, '')}/join#g=${encoded}`;
}

export function parsePublicGroupInviteInput(raw: string): PublicGroupInviteLink | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let encoded: string | null = null;
  const idx = trimmed.indexOf('#g=');
  if (idx !== -1) {
    encoded = trimmed.slice(idx + '#g='.length).split('&')[0]?.trim() ?? null;
  } else if (trimmed.startsWith('g=')) {
    encoded = trimmed.slice('g='.length).split('&')[0]?.trim() ?? null;
  }
  if (!encoded) return null;
  try {
    const json: unknown = JSON.parse(bytesToUtf8(fromBase64Url(encoded)));
    return PublicGroupInviteLinkSchema.parse(json);
  } catch {
    return null;
  }
}

export async function submitGroupJoinRequest(options: {
  httpClient: ShimHttpClient;
  invite: PublicGroupInviteLink;
  requesterDid: string;
  requesterX25519PubKey: string;
  requesterName: string;
  requesterAuthor?: AuthorRef;
  note?: string;
  powDifficulty?: number;
}): Promise<{ replyToken: string }> {
  const replyToken = toBase64Url(randomBytes(24));
  const body: GroupJoinRequestBody = GroupJoinRequestBodySchema.parse({
    requesterDid: options.requesterDid,
    requesterX25519PubKey: options.requesterX25519PubKey,
    requesterName: options.requesterName.trim().slice(0, 120),
    ...(options.requesterAuthor ? { requesterAuthor: options.requesterAuthor } : {}),
    ...(options.note?.trim() ? { note: options.note.trim().slice(0, 300) } : {}),
    requestedRole: options.invite.r,
    replyToken,
    requestedAt: new Date().toISOString(),
  });

  const envelope = await sealDropBoxEnvelope({
    spaceDid: options.invite.s,
    recipientX25519PublicKey: fromBase64Url(options.invite.k),
    payload: {
      appId: 'group-join',
      schema: GROUP_JOIN_REQUEST_SCHEMA_URI,
      senderDid: options.requesterDid,
      body,
    },
  });

  const challenge = toBase64Url(randomBytes(12));
  const pow = await solvePowChallenge({
    spaceDid: envelope.spaceDid,
    challenge,
    difficulty: options.powDifficulty ?? 14,
  });
  await options.httpClient.requestJson('POST', '/api/dropbox', DropBoxSubmitResponseSchema, {
    authenticated: false,
    body: {
      envelope: DropBoxEnvelopeSchema.parse(envelope),
      botChallenge: pow,
    },
  });

  return { replyToken };
}

export async function publishGroupJoinApproval(options: {
  httpClient: ShimHttpClient;
  replyToken: string;
  requesterX25519PubKey: string;
  senderDid: string;
  approval: GroupJoinApprovalBody;
  ttlSeconds?: number;
}): Promise<{ ok: true; expiresAt: string }> {
  const validated = GroupJoinApprovalBodySchema.parse(options.approval);
  const encryptedInvite = await sealDropBoxEnvelope({
    spaceDid: validated.spaceDid,
    recipientX25519PublicKey: fromBase64Url(options.requesterX25519PubKey),
    payload: {
      appId: 'group-join-approval',
      schema: GROUP_JOIN_APPROVAL_SCHEMA_URI,
      senderDid: options.senderDid,
      body: validated,
    },
  });

  return options.httpClient.requestJson(
    'POST',
    '/api/v1/chat-invites',
    PublishChatInviteResponseSchema,
    {
      body: {
        replyToken: options.replyToken,
        spaceDid: validated.spaceDid,
        encryptedInvite,
        ttlSeconds: options.ttlSeconds ?? 24 * 3600,
      },
    },
  );
}

export async function pollGroupJoinApproval(options: {
  httpClient: ShimHttpClient;
  replyToken: string;
  requesterX25519PrivateKey: Uint8Array;
}): Promise<{ status: 'pending' } | { status: 'ready'; approval: GroupJoinApprovalBody }> {
  const res = await options.httpClient.requestJson(
    'GET',
    `/api/v1/chat-invites/${encodeURIComponent(options.replyToken)}`,
    PollChatInviteResponseSchema,
    { authenticated: false },
  );
  if (res.status === 'pending') {
    return { status: 'pending' };
  }

  const opened = await openDropBoxEnvelope({
    envelope: res.encryptedInvite,
    expectedSpaceDid: res.encryptedInvite.spaceDid,
    recipientX25519PrivateKey: options.requesterX25519PrivateKey,
  });
  if (
    opened.appId !== 'group-join-approval' ||
    opened.schema !== GROUP_JOIN_APPROVAL_SCHEMA_URI
  ) {
    throw new Error('Unexpected group approval payload.');
  }
  const approval = GroupJoinApprovalBodySchema.parse(opened.body);
  if (approval.spaceDid !== res.encryptedInvite.spaceDid) {
    throw new Error('Group approval spaceDid mismatch.');
  }
  return { status: 'ready', approval };
}
