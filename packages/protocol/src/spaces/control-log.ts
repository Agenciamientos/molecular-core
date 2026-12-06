import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import { fromBase64Url, sha256Base64Url, toBase64Url } from '../utils/bytes.js';
import { canonicalJsonBytes } from '../utils/canonical-json.js';
import type { Ed25519KeyPair } from '../identity/derivation.js';
import { decodeEd25519DidKey, isValidEd25519DidKey } from '../identity/did-key.js';
import { type SpaceRole, SpaceRoleSchema } from './capabilities.js';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const AppVisibilitySchema = z.enum(['private', 'public-read', 'public-dropbox']);
export type AppVisibility = z.infer<typeof AppVisibilitySchema>;

export const ControlEventSignatureSchema = z.object({
  signerDid: DidKeySchema,
  sig: z.string().min(1),
});
export type ControlEventSignature = z.infer<typeof ControlEventSignatureSchema>;

const BaseControlEventSchema = z.object({
  spaceDid: DidKeySchema,
  seq: z.number().int().nonnegative(),
  prev: z.array(z.string().min(1)),
  timestamp: z.string().datetime(),
  signatures: z.array(ControlEventSignatureSchema).min(1),
});

export const SpaceGenesisPayloadSchema = z.object({
  stewards: z.array(DidKeySchema).min(1),
  dropboxPubKey: z.string().min(1),
  quorumThreshold: z.number().int().min(1).default(1),
});

export const MemberAddPayloadSchema = z.object({
  targetDid: DidKeySchema,
  role: SpaceRoleSchema,
  kind: z.enum(['persona', 'device', 'custodial', 'app']).default('persona'),
  allowedApps: z.array(z.string().min(1)).optional(),
  appLabel: z.string().trim().min(1).max(80).optional(),
  appOrigin: z.string().trim().min(1).max(256).optional(),
});

export const MemberRevokePayloadSchema = z.object({
  targetDid: DidKeySchema,
  reason: z.string().max(200).optional(),
});

export const AppInstallPayloadSchema = z.object({
  appId: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  schemaUri: z.string().url(),
  visibility: z.array(AppVisibilitySchema).min(1),
  allowedRoles: z.array(SpaceRoleSchema).min(1),
});

export const AppRemovePayloadSchema = z.object({
  appId: z.string().min(1),
});

export const KeyRotatePayloadSchema = z.object({
  epochId: z.number().int().min(1),
  /** Map from recipient DID to base64url wrapped epoch key blob. */
  wrappedKeys: z.record(z.string(), z.string().min(1)),
});

export const PolicyUpdatePayloadSchema = z.object({
  quorumThreshold: z.number().int().min(1),
});

export const SpaceLockModeSchema = z.enum(['unlocked', 'steward-only', 'frozen']);
export type SpaceLockMode = z.infer<typeof SpaceLockModeSchema>;

export const SpaceLockPayloadSchema = z.object({
  mode: SpaceLockModeSchema,
  /** Optional list of specific appIds to lock; omitted or empty applies Space-wide. */
  lockedApps: z.array(z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/)).optional(),
  reason: z.string().trim().max(200).optional(),
});
export type SpaceLockPayload = z.infer<typeof SpaceLockPayloadSchema>;

export const ControlEventSchema = z.discriminatedUnion('type', [
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/space.genesis/v1'),
    payload: SpaceGenesisPayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/member.add/v1'),
    payload: MemberAddPayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/member.revoke/v1'),
    payload: MemberRevokePayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/app.install/v1'),
    payload: AppInstallPayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/app.remove/v1'),
    payload: AppRemovePayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/key.rotate/v1'),
    payload: KeyRotatePayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/policy.update/v1'),
    payload: PolicyUpdatePayloadSchema,
  }),
  BaseControlEventSchema.extend({
    type: z.literal('molecular/control/space.lock/v1'),
    payload: SpaceLockPayloadSchema,
  }),
]);

export type ControlEvent = z.infer<typeof ControlEventSchema>;
export type UnsignedControlEvent = Omit<ControlEvent, 'signatures'>;

export interface SpaceMemberRecord {
  did: string;
  role: SpaceRole;
  kind: 'persona' | 'device' | 'custodial' | 'app';
  allowedApps?: string[];
  appLabel?: string;
  appOrigin?: string;
}

export interface InstalledAppRecord {
  appId: string;
  schemaUri: string;
  visibility: AppVisibility[];
  allowedRoles: SpaceRole[];
}

export interface SpaceLockState {
  mode: SpaceLockMode;
  lockedApps: string[];
  lockedBy?: string;
  lockedAt?: string;
  reason?: string;
}

export interface MaterializedSpaceState {
  spaceDid: string;
  dropboxPubKey: string;
  quorumThreshold: number;
  members: Map<string, SpaceMemberRecord>;
  revokedDids: Set<string>;
  apps: Map<string, InstalledAppRecord>;
  lock: SpaceLockState;
  currentEpochId: number;
  lastSeq: number;
  lastHash: string;
}

function unsignedControlEventBytes(event: UnsignedControlEvent): Uint8Array {
  return canonicalJsonBytes({
    type: event.type,
    spaceDid: event.spaceDid,
    seq: event.seq,
    prev: event.prev,
    timestamp: event.timestamp,
    payload: event.payload,
  });
}

export async function hashControlEvent(event: ControlEvent): Promise<string> {
  return sha256Base64Url(canonicalJsonBytes(event));
}

export function signControlEvent(
  unsigned: UnsignedControlEvent,
  signers: Ed25519KeyPair[],
): ControlEvent {
  if (signers.length === 0) {
    throw new Error('At least one signer is required to sign a control event.');
  }

  const payloadBytes = unsignedControlEventBytes(unsigned);
  const signatures: ControlEventSignature[] = signers.map((signer) => ({
    signerDid: signer.did,
    sig: toBase64Url(ed25519.sign(payloadBytes, signer.privateKey)),
  }));

  return ControlEventSchema.parse({
    ...unsigned,
    signatures,
  });
}

function verifySignatures(
  event: ControlEvent,
  authorizedSigners: ReadonlySet<string>,
  requiredCount: number,
): boolean {
  const { signatures, ...unsigned } = event;
  const payloadBytes = unsignedControlEventBytes(unsigned as UnsignedControlEvent);
  const verifiedUniqueSigners = new Set<string>();

  for (const entry of signatures) {
    if (!authorizedSigners.has(entry.signerDid) || verifiedUniqueSigners.has(entry.signerDid)) {
      continue;
    }
    try {
      const pubKey = decodeEd25519DidKey(entry.signerDid);
      const sigBytes = fromBase64Url(entry.sig);
      if (ed25519.verify(sigBytes, payloadBytes, pubKey)) {
        verifiedUniqueSigners.add(entry.signerDid);
      }
    } catch {
      return false;
    }
  }

  return verifiedUniqueSigners.size >= requiredCount;
}

const LOCK_MODE_RANK: Record<SpaceLockMode, number> = {
  unlocked: 0,
  'steward-only': 1,
  frozen: 2,
};

/**
 * Returns the canonical Willow path for a Control Log sequence number.
 */
export function canonicalControlEventPath(seq: number): string {
  return `/_meta/control/${String(seq).padStart(8, '0')}`;
}

/**
 * Returns true ONLY when `nextPayload` initiates or tightens (never weakens) `current` lock state.
 * Used to enforce asymmetric quorum (ADR-014 Stage 18e): 1-of-N Stewards can initiate or tighten
 * an emergency lock, while unlocking or weakening an existing lock requires M-of-N `quorumThreshold`.
 */
export function isLockTightening(
  current: SpaceLockState,
  nextPayload: SpaceLockPayload,
): boolean {
  if (nextPayload.mode === 'unlocked') {
    return false;
  }
  if (current.mode === 'unlocked') {
    return true;
  }
  if (LOCK_MODE_RANK[nextPayload.mode] < LOCK_MODE_RANK[current.mode]) {
    return false;
  }
  const nextApps = Array.from(new Set(nextPayload.lockedApps ?? []));
  if (current.lockedApps.length === 0 && nextApps.length > 0) {
    // Narrowing a Space-wide lock to a subset of apps weakens the lock
    return false;
  }
  if (current.lockedApps.length > 0 && nextApps.length > 0) {
    // Removing any currently locked app weakens the lock
    for (const appId of current.lockedApps) {
      if (!nextApps.includes(appId)) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Replays and cryptographically verifies an ordered Space Control Log (/_meta/control),
 * enforcing genesis authority, hash chaining, steward revocations, and M-of-N quorum rules.
 */
export async function replayControlLog(rawEvents: unknown[]): Promise<MaterializedSpaceState> {
  if (rawEvents.length === 0) {
    throw new Error('Control log cannot be empty; missing space.genesis event.');
  }

  const genesis = ControlEventSchema.parse(rawEvents[0]);
  if (genesis.type !== 'molecular/control/space.genesis/v1') {
    throw new Error('First control log event must be space.genesis.');
  }
  if (genesis.seq !== 0 || genesis.prev.length !== 0) {
    throw new Error('space.genesis must have seq=0 and empty prev array.');
  }
  if (!verifySignatures(genesis, new Set([genesis.spaceDid]), 1)) {
    throw new Error('Invalid space.genesis signature: must be signed by spaceDid.');
  }
  if (genesis.payload.quorumThreshold > genesis.payload.stewards.length) {
    throw new Error('Genesis quorumThreshold cannot exceed initial steward count.');
  }

  const members = new Map<string, SpaceMemberRecord>();
  for (const stewardDid of genesis.payload.stewards) {
    members.set(stewardDid, { did: stewardDid, role: 'steward', kind: 'persona' });
  }

  const state: MaterializedSpaceState = {
    spaceDid: genesis.spaceDid,
    dropboxPubKey: genesis.payload.dropboxPubKey,
    quorumThreshold: genesis.payload.quorumThreshold,
    members,
    revokedDids: new Set<string>(),
    apps: new Map<string, InstalledAppRecord>(),
    lock: {
      mode: 'unlocked',
      lockedApps: [],
    },
    currentEpochId: 0,
    lastSeq: 0,
    lastHash: await hashControlEvent(genesis),
  };

  for (let i = 1; i < rawEvents.length; i++) {
    const event = ControlEventSchema.parse(rawEvents[i]);

    if (event.spaceDid !== state.spaceDid) {
      throw new Error(`Event seq=${event.seq} belongs to a different spaceDid.`);
    }
    if (event.seq !== state.lastSeq + 1) {
      throw new Error(`Non-sequential control event: expected seq=${state.lastSeq + 1}, got ${event.seq}.`);
    }
    if (!event.prev.includes(state.lastHash)) {
      throw new Error(`Broken causal hash chain at seq=${event.seq}.`);
    }
    if (event.type === 'molecular/control/space.genesis/v1') {
      throw new Error('Duplicate space.genesis event is forbidden.');
    }

    const activeStewards = new Set<string>();
    for (const [did, member] of state.members.entries()) {
      if (member.role === 'steward' && !state.revokedDids.has(did)) {
        activeStewards.add(did);
      }
    }

    // Asymmetric emergency lock threshold (ADR-014 Stage 18c / 18e):
    // Any 1 active Steward can initiate or tighten a lock immediately;
    // unlocking or weakening an active lock requires M-of-N quorumThreshold.
    const requiredSignatures =
      event.type === 'molecular/control/space.lock/v1' &&
      isLockTightening(state.lock, event.payload)
        ? 1
        : state.quorumThreshold;

    if (!verifySignatures(event, activeStewards, requiredSignatures)) {
      throw new Error(
        `Insufficient valid steward signatures at seq=${event.seq} (required quorum: ${requiredSignatures}).`,
      );
    }

    switch (event.type) {
      case 'molecular/control/member.add/v1': {
        state.revokedDids.delete(event.payload.targetDid);
        state.members.set(event.payload.targetDid, {
          did: event.payload.targetDid,
          role: event.payload.role,
          kind: event.payload.kind,
          ...(event.payload.allowedApps ? { allowedApps: event.payload.allowedApps } : {}),
          ...(event.payload.appLabel ? { appLabel: event.payload.appLabel } : {}),
          ...(event.payload.appOrigin ? { appOrigin: event.payload.appOrigin } : {}),
        });
        break;
      }
      case 'molecular/control/member.revoke/v1': {
        const remainingStewards = Array.from(state.members.values()).filter(
          (m) => m.role === 'steward' && m.did !== event.payload.targetDid,
        ).length;
        if (remainingStewards < state.quorumThreshold) {
          throw new Error(
            `Cannot revoke ${event.payload.targetDid}: would drop active stewards below quorumThreshold (${state.quorumThreshold}).`,
          );
        }
        state.members.delete(event.payload.targetDid);
        state.revokedDids.add(event.payload.targetDid);
        break;
      }
      case 'molecular/control/app.install/v1': {
        state.apps.set(event.payload.appId, {
          appId: event.payload.appId,
          schemaUri: event.payload.schemaUri,
          visibility: event.payload.visibility,
          allowedRoles: event.payload.allowedRoles,
        });
        break;
      }
      case 'molecular/control/app.remove/v1': {
        state.apps.delete(event.payload.appId);
        break;
      }
      case 'molecular/control/key.rotate/v1': {
        if (event.payload.epochId !== state.currentEpochId + 1) {
          throw new Error(
            `Invalid key.rotate epochId: expected ${state.currentEpochId + 1}, got ${event.payload.epochId}.`,
          );
        }
        state.currentEpochId = event.payload.epochId;
        break;
      }
      case 'molecular/control/policy.update/v1': {
        if (event.payload.quorumThreshold > activeStewards.size) {
          throw new Error(
            `quorumThreshold (${event.payload.quorumThreshold}) cannot exceed active steward count (${activeStewards.size}).`,
          );
        }
        state.quorumThreshold = event.payload.quorumThreshold;
        break;
      }
      case 'molecular/control/space.lock/v1': {
        if (event.payload.mode === 'unlocked') {
          state.lock = {
            mode: 'unlocked',
            lockedApps: [],
          };
        } else {
          const lockedBy = event.signatures.find((s) => activeStewards.has(s.signerDid))?.signerDid;
          state.lock = {
            mode: event.payload.mode,
            lockedApps: Array.from(new Set(event.payload.lockedApps ?? [])),
            ...(lockedBy ? { lockedBy } : {}),
            lockedAt: event.timestamp,
            ...(event.payload.reason ? { reason: event.payload.reason } : {}),
          };
        }
        break;
      }
    }

    state.lastSeq = event.seq;
    state.lastHash = await hashControlEvent(event);
  }

  return state;
}

/**
 * Evaluates whether a data-plane write by `authorDid` to `entryPath` is blocked
 * by the Space's materialized emergency lock state (ADR-014 Stage 18c).
 */
export function isWriteBlockedByLock(
  state: MaterializedSpaceState,
  authorDid: string,
  entryPath: string,
): boolean {
  if (entryPath === '/_meta/control' || entryPath.startsWith('/_meta/control/')) {
    return false;
  }
  if (state.lock.mode === 'unlocked') {
    return false;
  }

  if (state.lock.lockedApps.length > 0) {
    if (!entryPath.startsWith('/apps/')) {
      return false;
    }
    const appId = entryPath.slice('/apps/'.length).split('/')[0] ?? '';
    if (!state.lock.lockedApps.includes(appId)) {
      return false;
    }
  }

  if (state.lock.mode === 'frozen') {
    // Allow active Stewards to write co-signing proposals under /apps/proposals/* so a frozen
    // Space can always collect M-of-N Steward unlock signatures.
    if (entryPath === '/apps/proposals' || entryPath.startsWith('/apps/proposals/')) {
      const member = state.members.get(authorDid);
      if (member && member.role === 'steward' && !state.revokedDids.has(authorDid)) {
        return false;
      }
    }
    return true;
  }

  // steward-only mode: only active, non-revoked Stewards may write
  const member = state.members.get(authorDid);
  return !(member && member.role === 'steward' && !state.revokedDids.has(authorDid));
}

const AUTHOR_SCOPED_PATH_RE = /^\/apps\/[^/]+\/by\/(did:key:[^/]+)(?:\/|$)/;

/**
 * Enforces author isolation on `/apps/<appId>/by/<ownerDid>/*` paths (ADR-014 Stage 18b):
 * non-steward members may only write or delete under their own `by/<authorDid>` subtree.
 * Active Stewards remain permitted to moderate/delete any path.
 */
export function isAuthorScopedPathViolation(
  state: MaterializedSpaceState,
  authorDid: string,
  entryPath: string,
): boolean {
  const match = AUTHOR_SCOPED_PATH_RE.exec(entryPath);
  if (!match) {
    return false;
  }
  const ownerDid = match[1]!;
  if (ownerDid === authorDid) {
    return false;
  }
  const member = state.members.get(authorDid);
  const isActiveSteward = Boolean(
    member && member.role === 'steward' && !state.revokedDids.has(authorDid),
  );
  return !isActiveSteward;
}

export type SpaceWriteCheckResult =
  | { allowed: true }
  | { allowed: false; code: 'UNAUTHORIZED_WRITER' | 'SPACE_LOCKED'; reason: string };

/**
 * Authoritative Space-level write authorization check shared by SpaceClient, WillowSpaceStore
 * (P2P), and SpaceStoreManager (server) (ADR-014 Stage 18e):
 * - Enforces active non-revoked membership
 * - Blocks read-only `guest` role from all data-plane writes
 * - Enforces `member.allowedApps` when configured in `/_meta/control`
 * - Restricts flat `/apps/proposals/<id>` governance proposals to active Stewards
 * - Enforces `space.lock` and `/apps/<appId>/by/<authorDid>/*` author isolation
 */
export function checkSpaceDataWrite(
  state: MaterializedSpaceState,
  authorDid: string,
  entryPath: string,
): SpaceWriteCheckResult {
  const member = state.members.get(authorDid);
  if (!member || state.revokedDids.has(authorDid)) {
    return {
      allowed: false,
      code: 'UNAUTHORIZED_WRITER',
      reason: `Writer ${authorDid} is not an active authorized member of ${state.spaceDid}.`,
    };
  }

  const isControlPath =
    entryPath === '/_meta/control' || entryPath.startsWith('/_meta/control/');
  if (isControlPath) {
    return { allowed: true };
  }

  const isSteward = member.role === 'steward';

  if (member.role === 'guest') {
    return {
      allowed: false,
      code: 'UNAUTHORIZED_WRITER',
      reason: `Guest member ${authorDid} has read-only access and cannot write to "${entryPath}".`,
    };
  }

  if (!isSteward && member.allowedApps && member.allowedApps.length > 0) {
    if (!entryPath.startsWith('/apps/')) {
      return {
        allowed: false,
        code: 'UNAUTHORIZED_WRITER',
        reason: `Member ${authorDid} is scoped to allowedApps and cannot write to "${entryPath}".`,
      };
    }
    const appId = entryPath.slice('/apps/'.length).split('/')[0] ?? '';
    if (!member.allowedApps.includes(appId)) {
      return {
        allowed: false,
        code: 'UNAUTHORIZED_WRITER',
        reason: `Member ${authorDid} is not authorized to write to app "${appId}".`,
      };
    }
  }

  // Flat /apps/proposals/<id> governance proposals are Steward-only;
  // non-steward drafts must live under /apps/proposals/by/<authorDid>/*.
  if (
    !isSteward &&
    (entryPath === '/apps/proposals' ||
      (entryPath.startsWith('/apps/proposals/') && !entryPath.startsWith('/apps/proposals/by/')))
  ) {
    return {
      allowed: false,
      code: 'UNAUTHORIZED_WRITER',
      reason: `Only active Stewards may write governance proposals at "${entryPath}".`,
    };
  }

  if (isWriteBlockedByLock(state, authorDid, entryPath)) {
    return {
      allowed: false,
      code: 'SPACE_LOCKED',
      reason: `Writes to "${entryPath}" are currently blocked (${state.lock.mode}).`,
    };
  }

  if (isAuthorScopedPathViolation(state, authorDid, entryPath)) {
    return {
      allowed: false,
      code: 'UNAUTHORIZED_WRITER',
      reason: `Writer ${authorDid} cannot modify another member's author-scoped path "${entryPath}".`,
    };
  }

  return { allowed: true };
}
