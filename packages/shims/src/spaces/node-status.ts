import { z } from 'zod';

/** Private Habitat Willow appId storing persisted Companion Node status snapshots. */
export const NODE_STATUS_APP_ID = 'node-status';

/** Live Habitat EphemeralChannel topic for Companion Node presence heartbeats. */
export const NODE_STATUS_TOPIC = 'node.status';

/**
 * Duration after `lastSeenAt` beyond which a Companion Node without a fresh heartbeat
 * is treated as Offline in the Web UI (guards against unexpected SIGKILL / power loss).
 */
export const NODE_OFFLINE_STALE_MS = 90_000;

export const NodeSpaceStatusSummarySchema = z.object({
  spaceDid: z.string().min(1),
  label: z.string().min(1).max(120),
  kind: z.enum(['homestead', 'group', 'chat']),
  usedBytes: z.number().int().nonnegative(),
  quotaBytes: z.number().int().nonnegative(),
  blobCount: z.number().int().nonnegative(),
  snapshotCount: z.number().int().nonnegative(),
});
export type NodeSpaceStatusSummary = z.infer<typeof NodeSpaceStatusSummarySchema>;

export const CompanionNodeStatusSchema = z.object({
  v: z.literal(1),
  deviceDid: z.string().min(1),
  deviceLabel: z.string().min(1).max(120),
  state: z.enum(['online', 'offline']),
  health: z.enum(['ok', 'degraded']),
  healthWarning: z.string().max(300).optional(),
  lastSeenAt: z.string().datetime(),
  totalUsedBytes: z.number().int().nonnegative(),
  totalQuotaBytes: z.number().int().nonnegative(),
  totalBlobCount: z.number().int().nonnegative(),
  totalSnapshotCount: z.number().int().nonnegative(),
  spaces: z.array(NodeSpaceStatusSummarySchema),
});
export type CompanionNodeStatus = z.infer<typeof CompanionNodeStatusSchema>;

/**
 * Computes whether a reported Companion Node status should be considered live/online
 * at `nowMs`, guarding against stale `state: 'online'` records left after a crash.
 */
export function isCompanionNodeOnline(
  status: Pick<CompanionNodeStatus, 'state' | 'lastSeenAt'>,
  nowMs = Date.now(),
  staleMs = NODE_OFFLINE_STALE_MS,
): boolean {
  if (status.state !== 'online') {
    return false;
  }
  const seenMs = Date.parse(status.lastSeenAt);
  if (!Number.isFinite(seenMs)) {
    return false;
  }
  return nowMs - seenMs <= staleMs;
}
