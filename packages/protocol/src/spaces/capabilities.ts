import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import { fromBase64Url, toBase64Url } from '../utils/bytes.js';
import { canonicalJsonBytes } from '../utils/canonical-json.js';
import type { Ed25519KeyPair } from '../identity/derivation.js';
import { decodeEd25519DidKey, isValidEd25519DidKey } from '../identity/did-key.js';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const SpaceRoleSchema = z.enum(['steward', 'member', 'guest']);
export type SpaceRole = z.infer<typeof SpaceRoleSchema>;

export const CapabilityActionSchema = z.enum([
  'space/govern',
  'dropbox/decrypt',
  'app/read',
  'app/write',
  'app/publish',
  '*',
]);
export type CapabilityAction = z.infer<typeof CapabilityActionSchema>;

export const CapabilityGrantSchema = z.object({
  /** Resource scope, e.g. "space", "dropbox", "app:*", "app:appointments", "app:homework/did:key:..." */
  with: z.string().min(1).max(256),
  can: CapabilityActionSchema,
});
export type CapabilityGrant = z.infer<typeof CapabilityGrantSchema>;

export interface CapabilityToken {
  version: 1;
  iss: string;
  aud: string;
  spaceDid: string;
  caps: CapabilityGrant[];
  nbf?: number;
  exp?: number;
  prf?: CapabilityToken[];
  sig: string;
}

export const CapabilityTokenSchema: z.ZodType<CapabilityToken> = z.lazy(() =>
  z.object({
    version: z.literal(1),
    iss: DidKeySchema,
    aud: DidKeySchema,
    spaceDid: DidKeySchema,
    caps: z.array(CapabilityGrantSchema).min(1),
    nbf: z.number().int().nonnegative().optional(),
    exp: z.number().int().nonnegative().optional(),
    prf: z.array(CapabilityTokenSchema).optional(),
    sig: z.string().min(1),
  }),
);

/**
 * Expands a starter role bundle into concrete capability grants (Spec 02 §3).
 */
export function roleToCapabilities(
  role: SpaceRole,
  options?: { appIds?: string[]; guestPathPrefix?: string; allowDropboxDecrypt?: boolean },
): CapabilityGrant[] {
  if (role === 'steward') {
    return [
      { with: 'space', can: 'space/govern' },
      { with: 'dropbox', can: 'dropbox/decrypt' },
      { with: 'app:*', can: '*' },
    ];
  }

  const appIds = options?.appIds ?? [];
  if (role === 'member') {
    const grants: CapabilityGrant[] = appIds.flatMap((appId) => [
      { with: `app:${appId}`, can: 'app/read' as const },
      { with: `app:${appId}`, can: 'app/write' as const },
    ]);
    if (options?.allowDropboxDecrypt) {
      grants.push({ with: 'dropbox', can: 'dropbox/decrypt' });
    }
    return grants;
  }

  // guest
  const target = options?.guestPathPrefix
    ? `app:${options.guestPathPrefix}`
    : appIds[0]
      ? `app:${appIds[0]}`
      : 'app:public';
  return [{ with: target, can: 'app/read' }];
}

export interface GroupMemberCapabilitiesOptions {
  role: SpaceRole;
  memberDid: string;
  /**
   * Optional explicit app IDs this member can read. When omitted, defaults to
   * `app:*` (`app/read`) for backward compatibility. When provided, only listed
   * apps (plus `catalog`, `writeApps`, `ownOnlyApps`, and `publishApps`) get
   * `app/read` grants so scoped collaborators (e.g. Site Editors) stay isolated.
   */
  readApps?: readonly string[];
  /** App IDs where this member has full `app/write` access (empty = Read-Only). */
  writeApps?: readonly string[];
  /** Optional app IDs where this member can only write under `/apps/<appId>/by/<memberDid>/*`. */
  ownOnlyApps?: readonly string[];
  /** Optional public-facing app IDs (e.g. `storefront`, `feed`) granted both `app/write` and `app/publish`. */
  publishApps?: readonly string[];
  /** Allow decrypting Space Drop-Box items (defaults to false for non-stewards). */
  allowDropboxDecrypt?: boolean;
}

/**
 * Builds granular capability grants for a Group Space member (Stage 10b / Stage 17a):
 * - `steward` receives full governance & app wildcard grants.
 * - `member` / `guest` receive either `app:*` read or explicit narrowed `readApps`
 *   grants, plus per-app write/publish or per-member subpath (`app:<appId>/by/<memberDid>`)
 *   write grants.
 */
export function buildGroupMemberCapabilities(
  options: GroupMemberCapabilitiesOptions,
): CapabilityGrant[] {
  if (options.role === 'steward') {
    return roleToCapabilities('steward');
  }

  const grants: CapabilityGrant[] = [];
  if (options.readApps === undefined) {
    grants.push({ with: 'app:*', can: 'app/read' });
  } else {
    const readSet = new Set<string>(['catalog']);
    for (const list of [
      options.readApps,
      options.writeApps,
      options.ownOnlyApps,
      options.publishApps,
    ]) {
      for (const appId of list ?? []) {
        const trimmed = appId.trim();
        if (trimmed) readSet.add(trimmed);
      }
    }
    for (const appId of readSet) {
      grants.push({ with: `app:${appId}`, can: 'app/read' });
    }
  }

  if (options.role === 'guest') {
    return grants;
  }

  const ownOnlySet = new Set(options.ownOnlyApps ?? []);
  const seenWrite = new Set<string>();
  for (const appId of options.writeApps ?? []) {
    const trimmed = appId.trim();
    if (!trimmed || seenWrite.has(trimmed)) continue;
    seenWrite.add(trimmed);
    if (ownOnlySet.has(trimmed)) {
      grants.push({ with: `app:${trimmed}/by/${options.memberDid}`, can: 'app/write' });
    } else {
      grants.push({ with: `app:${trimmed}`, can: 'app/write' });
    }
  }
  for (const appId of ownOnlySet) {
    const trimmed = appId.trim();
    if (!trimmed || seenWrite.has(trimmed)) continue;
    seenWrite.add(trimmed);
    grants.push({ with: `app:${trimmed}/by/${options.memberDid}`, can: 'app/write' });
  }

  const seenPublish = new Set<string>();
  for (const appId of options.publishApps ?? []) {
    const trimmed = appId.trim();
    if (!trimmed || seenPublish.has(trimmed)) continue;
    seenPublish.add(trimmed);
    if (!seenWrite.has(trimmed)) {
      seenWrite.add(trimmed);
      grants.push({ with: `app:${trimmed}`, can: 'app/write' });
    }
    grants.push({ with: `app:${trimmed}`, can: 'app/publish' });
  }

  if (options.allowDropboxDecrypt) {
    grants.push({ with: 'dropbox', can: 'dropbox/decrypt' });
  }
  return grants;
}

function unsignedCapabilityBytes(token: Omit<CapabilityToken, 'sig'>): Uint8Array {
  return canonicalJsonBytes({
    version: token.version,
    iss: token.iss,
    aud: token.aud,
    spaceDid: token.spaceDid,
    caps: token.caps,
    ...(token.nbf !== undefined ? { nbf: token.nbf } : {}),
    ...(token.exp !== undefined ? { exp: token.exp } : {}),
    ...(token.prf !== undefined ? { prf: token.prf } : {}),
  });
}

export function issueCapabilityToken(params: {
  issuer: Ed25519KeyPair;
  audienceDid: string;
  spaceDid: string;
  caps: CapabilityGrant[];
  nbf?: number;
  exp?: number;
  prf?: CapabilityToken[];
}): CapabilityToken {
  if (!isValidEd25519DidKey(params.audienceDid)) {
    throw new Error('Invalid audience did:key.');
  }
  if (!isValidEd25519DidKey(params.spaceDid)) {
    throw new Error('Invalid space did:key.');
  }
  if (params.caps.length === 0) {
    throw new Error('Capability token must contain at least one capability grant.');
  }

  const unsigned: Omit<CapabilityToken, 'sig'> = {
    version: 1,
    iss: params.issuer.did,
    aud: params.audienceDid,
    spaceDid: params.spaceDid,
    caps: params.caps,
    ...(params.nbf !== undefined ? { nbf: params.nbf } : {}),
    ...(params.exp !== undefined ? { exp: params.exp } : {}),
    ...(params.prf !== undefined ? { prf: params.prf } : {}),
  };

  const sig = ed25519.sign(unsignedCapabilityBytes(unsigned), params.issuer.privateKey);
  return {
    ...unsigned,
    sig: toBase64Url(sig),
  };
}

function resourceCovers(parentResource: string, childResource: string): boolean {
  if (parentResource === childResource) {
    return true;
  }
  if (parentResource === 'app:*' && childResource.startsWith('app:')) {
    return true;
  }
  if (parentResource.endsWith('/*')) {
    const prefix = parentResource.slice(0, -1);
    return childResource.startsWith(prefix);
  }
  if (childResource.startsWith(`${parentResource}/`)) {
    return true;
  }
  return false;
}

function actionCovers(parentAction: CapabilityAction, childAction: CapabilityAction): boolean {
  if (parentAction === '*' || parentAction === childAction) {
    return true;
  }
  return false;
}

export function grantCovers(parent: CapabilityGrant, child: CapabilityGrant): boolean {
  return resourceCovers(parent.with, child.with) && actionCovers(parent.can, child.can);
}

/**
 * Checks whether a Space entry path (e.g. `/apps/tasks/item-1` or `/_meta/control/0001`)
 * is authorized by a UCAN capability grant list for the requested action.
 */
export function isPathCoveredByCapabilities(
  entryPath: string,
  caps: readonly CapabilityGrant[],
  action: 'app/read' | 'app/write' | 'app/publish' = 'app/write',
): boolean {
  if (entryPath.startsWith('/_meta/control')) {
    return caps.some(
      (g) => g.with === 'space' && (g.can === 'space/govern' || g.can === '*'),
    );
  }
  if (entryPath.startsWith('/apps/')) {
    const rel = entryPath.slice('/apps/'.length);
    if (!rel) {
      return false;
    }
    const childGrant: CapabilityGrant = {
      with: `app:${rel}`,
      can: action,
    };
    return caps.some((g) => grantCovers(g, childGrant));
  }
  return caps.some(
    (g) => g.with === 'space' && (g.can === 'space/govern' || g.can === '*'),
  );
}

export interface VerifyCapabilityOptions {
  expectedSpaceDid: string;
  /** Optional set of trusted root issuer DIDs in addition to expectedSpaceDid (e.g. active stewards). */
  trustedRoots?: ReadonlySet<string>;
  /** Revoked DIDs (checked against iss and aud at every hop). */
  revokedDids?: ReadonlySet<string>;
  nowMs?: number;
  maxDepth?: number;
}

export interface CapabilityVerificationResult {
  valid: boolean;
  reason?: string;
}

/**
 * Verifies a UCAN-aligned capability token and its full delegation proof chain.
 * Expiration, revocation, signature, and attenuation checks always execute before acceptance.
 */
export function verifyCapabilityChain(
  token: unknown,
  options: VerifyCapabilityOptions,
  depth = 0,
): CapabilityVerificationResult {
  const maxDepth = options.maxDepth ?? 8;
  if (depth > maxDepth) {
    return { valid: false, reason: 'Capability delegation chain exceeded maximum depth.' };
  }

  const parsed = CapabilityTokenSchema.safeParse(token);
  if (!parsed.success) {
    return { valid: false, reason: 'Malformed capability token.' };
  }

  const data = parsed.data;
  const nowMs = options.nowMs ?? Date.now();

  // 1. Time bounds first (expiration & not-before)
  if (data.exp !== undefined && nowMs >= data.exp) {
    return { valid: false, reason: 'Capability token has expired.' };
  }
  if (data.nbf !== undefined && nowMs < data.nbf) {
    return { valid: false, reason: 'Capability token is not yet valid.' };
  }

  // 2. Scope & revocation checks
  if (data.spaceDid !== options.expectedSpaceDid) {
    return { valid: false, reason: 'Capability spaceDid mismatch.' };
  }
  if (options.revokedDids?.has(data.iss) || options.revokedDids?.has(data.aud)) {
    return { valid: false, reason: 'Issuer or audience DID has been revoked.' };
  }

  // 3. Cryptographic Ed25519 signature check
  try {
    const pubKey = decodeEd25519DidKey(data.iss);
    const sigBytes = fromBase64Url(data.sig);
    const { sig: _sig, ...unsigned } = data;
    if (!ed25519.verify(sigBytes, unsignedCapabilityBytes(unsigned), pubKey)) {
      return { valid: false, reason: 'Invalid Ed25519 signature on capability token.' };
    }
  } catch {
    return { valid: false, reason: 'Failed to decode issuer key or signature.' };
  }

  // 4. Root authority check
  const isRootAuthority =
    data.iss === options.expectedSpaceDid || Boolean(options.trustedRoots?.has(data.iss));
  if (isRootAuthority) {
    return { valid: true };
  }

  // 5. Proof chain attenuation check
  if (!data.prf || data.prf.length === 0) {
    return { valid: false, reason: 'Non-root issuer must provide delegation proofs (prf).' };
  }

  const validParentGrants: CapabilityGrant[] = [];
  for (const parent of data.prf) {
    if (parent.aud !== data.iss) {
      return { valid: false, reason: 'Proof audience does not match delegating issuer.' };
    }
    if (parent.exp !== undefined && (data.exp === undefined || data.exp > parent.exp)) {
      return { valid: false, reason: 'Child token cannot outlive parent proof expiration.' };
    }
    const parentResult = verifyCapabilityChain(parent, options, depth + 1);
    if (!parentResult.valid) {
      return parentResult;
    }
    validParentGrants.push(...parent.caps);
  }

  for (const childGrant of data.caps) {
    const covered = validParentGrants.some((parentGrant) => grantCovers(parentGrant, childGrant));
    if (!covered) {
      return {
        valid: false,
        reason: `Delegated capability (${childGrant.with} / ${childGrant.can}) is not attenuated from proofs.`,
      };
    }
  }

  return { valid: true };
}
