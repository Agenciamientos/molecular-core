import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import {
  type CapabilityToken,
  CapabilityTokenSchema,
  type Ed25519KeyPair,
  ed25519KeyPairFromPrivateKey,
  fromBase64Url,
  isValidEd25519DidKey,
  type SpaceRole,
  SpaceRoleSchema,
  toBase64Url,
  verifyCapabilityChain,
  type X25519KeyPair,
  x25519KeyPairFromPrivateKey,
} from '@molecular/protocol';
import {
  extractInviteSecretFromInput,
  fetchOneClickSpaceInvite,
  parsePublicGroupInviteInput,
  parseSpaceMemberInvite,
  pollGroupJoinApproval,
  type ShimHttpClient,
  submitGroupJoinRequest,
} from '@molecular/shims';
import { z } from 'zod';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const JoinedGroupCredentialSchema = z.object({
  spaceDid: DidKeySchema,
  label: z.string().min(1).max(120),
  role: SpaceRoleSchema,
  capability: CapabilityTokenSchema,
  /** Optional dedicated keypair (used for 1-click invites; defaults to node device keys). */
  actorSignPrivateKey: z.string().min(1).optional(),
  actorX25519PrivateKey: z.string().min(1).optional(),
  /** Optional pre-join historical epoch keys (`epochId -> base64url(32-byte key)`). */
  historicalEpochKeys: z.record(z.string(), z.string().min(1)).optional(),
  joinedAt: z.string().datetime(),
});
export type JoinedGroupCredential = z.infer<typeof JoinedGroupCredentialSchema>;

export const GroupsKeystoreFileSchema = z.object({
  version: z.literal(1),
  groups: z.record(z.string(), JoinedGroupCredentialSchema).default({}),
});
export type GroupsKeystoreFile = z.infer<typeof GroupsKeystoreFileSchema>;

export interface ResolvedGroupActor {
  credential: JoinedGroupCredential;
  capability: CapabilityToken;
  actorSign: Ed25519KeyPair;
  actorX25519: X25519KeyPair;
  historicalEpochKeys?: Record<number, Uint8Array>;
}

export function getGroupsKeystorePath(dataDir: string): string {
  return path.join(path.resolve(dataDir), 'groups.json');
}

export async function loadJoinedGroups(dataDir: string): Promise<JoinedGroupCredential[]> {
  const filePath = getGroupsKeystorePath(dataDir);
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    const parsed = GroupsKeystoreFileSchema.parse(JSON.parse(raw));
    return Object.values(parsed.groups).sort((a, b) => a.label.localeCompare(b.label));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return [];
    }
    throw err;
  }
}

async function writeJoinedGroupsFile(
  dataDir: string,
  groupsMap: Record<string, JoinedGroupCredential>,
): Promise<string> {
  const resolvedDir = path.resolve(dataDir);
  await fs.mkdir(resolvedDir, { recursive: true, mode: 0o700 });
  const targetPath = getGroupsKeystorePath(resolvedDir);
  const tmpPath = `${targetPath}.${crypto.randomUUID().slice(0, 8)}.tmp`;

  const payload = GroupsKeystoreFileSchema.parse({
    version: 1,
    groups: groupsMap,
  });

  try {
    await fs.writeFile(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
    await fs.chmod(tmpPath, 0o600).catch(() => {});
    await fs.rename(tmpPath, targetPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
  return targetPath;
}

export async function saveJoinedGroup(
  dataDir: string,
  credential: JoinedGroupCredential,
): Promise<JoinedGroupCredential> {
  const validated = JoinedGroupCredentialSchema.parse(credential);
  const existing = await loadJoinedGroups(dataDir);
  const map: Record<string, JoinedGroupCredential> = {};
  for (const g of existing) {
    map[g.spaceDid] = g;
  }
  map[validated.spaceDid] = validated;
  await writeJoinedGroupsFile(dataDir, map);
  return validated;
}

export async function removeJoinedGroup(
  dataDir: string,
  spaceDid: string,
): Promise<boolean> {
  const existing = await loadJoinedGroups(dataDir);
  const map: Record<string, JoinedGroupCredential> = {};
  let removed = false;
  for (const g of existing) {
    if (g.spaceDid === spaceDid) {
      removed = true;
    } else {
      map[g.spaceDid] = g;
    }
  }
  if (removed) {
    await writeJoinedGroupsFile(dataDir, map);
  }
  return removed;
}

export function resolveGroupActorKeys(
  credential: JoinedGroupCredential,
  fallbackDeviceSign: Ed25519KeyPair,
  fallbackDeviceX25519: X25519KeyPair,
): ResolvedGroupActor {
  const actorSign = credential.actorSignPrivateKey
    ? ed25519KeyPairFromPrivateKey(fromBase64Url(credential.actorSignPrivateKey))
    : fallbackDeviceSign;
  const actorX25519 = credential.actorX25519PrivateKey
    ? x25519KeyPairFromPrivateKey(fromBase64Url(credential.actorX25519PrivateKey))
    : fallbackDeviceX25519;

  if (credential.capability.aud !== actorSign.did) {
    throw new Error(
      `Group credential capability audience (${credential.capability.aud}) does not match actor (${actorSign.did}).`,
    );
  }

  let historicalEpochKeys: Record<number, Uint8Array> | undefined;
  if (credential.historicalEpochKeys) {
    const decoded: Record<number, Uint8Array> = {};
    for (const [epochIdStr, encodedKey] of Object.entries(credential.historicalEpochKeys)) {
      const parsedId = Number(epochIdStr);
      if (!Number.isInteger(parsedId) || parsedId < 1) continue;
      const raw = fromBase64Url(encodedKey);
      if (raw.length === 32) {
        decoded[parsedId] = raw;
      }
    }
    if (Object.keys(decoded).length > 0) {
      historicalEpochKeys = decoded;
    }
  }

  return {
    credential,
    capability: credential.capability,
    actorSign,
    actorX25519,
    ...(historicalEpochKeys ? { historicalEpochKeys } : {}),
  };
}

export interface JoinGroupWithInputOptions {
  rawInput: string;
  httpClient: ShimHttpClient;
  deviceSign: Ed25519KeyPair;
  deviceX25519: X25519KeyPair;
  deviceLabel: string;
  note?: string;
  pollIntervalMs?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  onPendingApproval?: (info: { spaceDid: string; label: string; replyToken: string }) => void;
}

async function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw new Error('Cancelled.');
  }
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Cancelled.'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Joins a Group Space from any Molecular invite format:
 * 1. 1-click invite link (`/join#<secret>`)
 * 2. Direct member invite code (`mol-invite:...`)
 * 3. Public group join request link (`/join#g=...` — submits PoW request and polls until approved)
 */
export async function joinGroupFromInviteInput(
  options: JoinGroupWithInputOptions,
): Promise<JoinedGroupCredential> {
  const raw = options.rawInput.trim();
  if (!raw) {
    throw new Error('Group invite URL or code cannot be empty.');
  }

  // 1. Public group join link (/join#g=...)
  const publicInvite = parsePublicGroupInviteInput(raw);
  if (publicInvite) {
    const { replyToken } = await submitGroupJoinRequest({
      httpClient: options.httpClient,
      invite: publicInvite,
      requesterDid: options.deviceSign.did,
      requesterX25519PubKey: toBase64Url(options.deviceX25519.publicKey),
      requesterName: options.deviceLabel,
      ...(options.note ? { note: options.note } : {}),
    });

    options.onPendingApproval?.({
      spaceDid: publicInvite.s,
      label: publicInvite.l,
      replyToken,
    });

    const pollIntervalMs = Math.max(50, options.pollIntervalMs ?? 2_000);
    const timeoutMs = Math.max(500, options.timeoutMs ?? 5 * 60 * 1_000);
    const sleep = options.sleep ?? defaultSleep;
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      if (options.signal?.aborted) {
        throw new Error('Group join cancelled.');
      }
      const res = await pollGroupJoinApproval({
        httpClient: options.httpClient,
        replyToken,
        requesterX25519PrivateKey: options.deviceX25519.privateKey,
      });
      if (res.status === 'ready') {
        const verified = verifyCapabilityChain(res.approval.capability, {
          expectedSpaceDid: res.approval.spaceDid,
          trustedRoots: new Set([res.approval.capability.iss]),
        });
        if (!verified.valid) {
          throw new Error(verified.reason ?? 'Group approval capability is invalid.');
        }
        if (res.approval.capability.aud !== options.deviceSign.did) {
          throw new Error('Approved capability audience does not match this node.');
        }
        return JoinedGroupCredentialSchema.parse({
          spaceDid: res.approval.spaceDid,
          label: res.approval.label,
          role: res.approval.role,
          capability: res.approval.capability,
          ...(res.approval.historicalEpochKeys
            ? { historicalEpochKeys: res.approval.historicalEpochKeys }
            : {}),
          joinedAt: new Date().toISOString(),
        });
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await sleep(Math.min(pollIntervalMs, remaining), options.signal);
    }

    throw new Error('Timed out waiting for a Group Steward to approve the join request.');
  }

  // 2. 1-click invite link (/join#<secret>)
  const oneClickSecret = extractInviteSecretFromInput(raw);
  if (oneClickSecret) {
    const bundle = await fetchOneClickSpaceInvite({
      httpClient: options.httpClient,
      inviteSecret: oneClickSecret,
    });
    const verified = verifyCapabilityChain(bundle.capability, {
      expectedSpaceDid: bundle.spaceDid,
      trustedRoots: new Set([bundle.capability.iss]),
    });
    if (!verified.valid) {
      throw new Error(verified.reason ?? 'Invite link signature is invalid or expired.');
    }
    return JoinedGroupCredentialSchema.parse({
      spaceDid: bundle.spaceDid,
      label: bundle.label,
      role: bundle.role,
      capability: bundle.capability,
      actorSignPrivateKey: bundle.inviteSignPrivateKey,
      actorX25519PrivateKey: bundle.inviteX25519PrivateKey,
      ...(bundle.historicalEpochKeys
        ? { historicalEpochKeys: bundle.historicalEpochKeys }
        : {}),
      joinedAt: new Date().toISOString(),
    });
  }

  // 3. Direct member invite (mol-invite:...)
  const invite = parseSpaceMemberInvite(raw);
  if (invite.capability.spaceDid !== invite.spaceDid) {
    throw new Error('Invite capability does not match Space DID.');
  }
  if (invite.capability.aud !== options.deviceSign.did) {
    throw new Error(
      `This invite was issued for a different DID (${invite.capability.aud}). Run "molecular-node groups card" and request an invite for this node.`,
    );
  }
  const verified = verifyCapabilityChain(invite.capability, {
    expectedSpaceDid: invite.spaceDid,
    trustedRoots: new Set([invite.capability.iss]),
  });
  if (!verified.valid) {
    throw new Error(verified.reason ?? 'Invite capability signature is invalid or expired.');
  }
  return JoinedGroupCredentialSchema.parse({
    spaceDid: invite.spaceDid,
    label: invite.label,
    role: invite.role,
    capability: invite.capability,
    ...(invite.historicalEpochKeys
      ? { historicalEpochKeys: invite.historicalEpochKeys }
      : {}),
    joinedAt: new Date().toISOString(),
  });
}
