import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

import { EntryDriverKvStore } from '@earthstar/willow';
import {
  createMolecularWillowSchemes,
  DEFAULT_MAX_CLOCK_SKEW_MS,
  MAX_UINT64,
  stringPathToWillowPath,
  willowPathToStringPath,
  WillowSpaceStore,
  wouldPruneControlLog,
} from '@molecular/core';
import {
  bytesToUtf8,
  canonicalControlEventPath,
  type CapabilityGrant,
  checkSpaceDataWrite,
  type ControlEvent,
  ControlEventSchema,
  fromBase64Url,
  isPathCoveredByCapabilities,
  type MaterializedSpaceState,
  replayControlLog,
  sha256,
  toBase64Url,
} from '@molecular/protocol';

import type { ControlPlaneDb } from '../db/control-plane.js';
import { openSqliteDatabase, vacuumSqliteInto } from '../db/sqlite.js';
import { DiskPayloadDriver, sweepUnreferencedPayloadsFromArchive } from './disk-payload-driver.js';
import { initWillowKvSchema, SqliteKvDriver } from './sqlite-kv-driver.js';

interface ManagedSpaceHandle {
  store: WillowSpaceStore;
  kvDriver: SqliteKvDriver;
  payloadDriver: DiskPayloadDriver;
}

interface ArchiveRecordPreview {
  path: string;
  subspaceDid: string;
  timestamp: string;
  payloadBase64: string;
  authTokenBase64: string;
}

interface ArchivePreview {
  version: number;
  spaceDid: string;
  records: ArchiveRecordPreview[];
}

export type IngestArchiveResult =
  | {
      ok: true;
      nvmeUsedBytes: number;
      nvmeLimitBytes: number;
      spaceNvmeBytes: number;
      mergedArchive: Uint8Array;
    }
  | {
      ok: false;
      code:
        | 'QUOTA_EXCEEDED'
        | 'INVALID_ARCHIVE'
        | 'UNAUTHORIZED_WRITER'
        | 'SPACE_LOCKED'
        | 'SPACE_NOT_FOUND';
      message: string;
      nvmeUsedBytes?: number;
      nvmeLimitBytes?: number;
      requiredBytes?: number;
    };

const CONTROL_PREFIX = '/_meta/control/';
export const DEFAULT_MAX_ARCHIVE_BYTES = 16 * 1024 * 1024; // 16 MB
export const DEFAULT_MAX_ARCHIVE_RECORDS = 2_000;

/**
 * Manages blind-seeded WillowSpaceStore instances backed by node:sqlite + NVMe payload files.
 * Holds ZERO private decryption or signing keys; enforces Control Log writer authorization
 * and per-account NVMe byte quotas.
 */
export class SpaceStoreManager {
  private readonly willowDb: DatabaseSync;
  private readonly payloadsDir: string;
  private readonly controlDb: ControlPlaneDb;
  private readonly selfHealCorruptPayloads: boolean;
  private readonly maxClockSkewMs: number;
  private readonly maxArchiveBytes: number;
  private readonly maxArchiveRecords: number;
  private readonly nowMs: () => number;
  private readonly handles = new Map<string, ManagedSpaceHandle>();
  private readonly spaceLocks = new Map<string, Promise<unknown>>();
  private readonly schemes = createMolecularWillowSchemes();

  /**
   * Serializes read/write operations per Space so concurrent multi-user WebSocket
   * peers never race inside Willow's underlying KvDriver or PayloadDriver.
   */
  private async withSpaceLock<T>(spaceDid: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.spaceLocks.get(spaceDid) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const tracked = run.then(
      () => undefined,
      () => undefined,
    );
    this.spaceLocks.set(spaceDid, tracked);
    try {
      return await run;
    } finally {
      if (this.spaceLocks.get(spaceDid) === tracked) {
        this.spaceLocks.delete(spaceDid);
      }
    }
  }

  constructor(options: {
    willowDbPath: string;
    dataDir: string;
    controlDb: ControlPlaneDb;
    selfHealCorruptPayloads?: boolean;
    maxClockSkewMs?: number;
    maxArchiveBytes?: number;
    maxArchiveRecords?: number;
    nowMs?: () => number;
  }) {
    this.willowDb = openSqliteDatabase(options.willowDbPath);
    initWillowKvSchema(this.willowDb);
    this.payloadsDir = path.join(options.dataDir, 'payloads');
    this.controlDb = options.controlDb;
    this.selfHealCorruptPayloads = options.selfHealCorruptPayloads ?? false;
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    this.maxArchiveBytes = options.maxArchiveBytes ?? DEFAULT_MAX_ARCHIVE_BYTES;
    this.maxArchiveRecords = options.maxArchiveRecords ?? DEFAULT_MAX_ARCHIVE_RECORDS;
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  public getHandle(spaceDid: string): ManagedSpaceHandle {
    let handle = this.handles.get(spaceDid);
    if (handle) {
      return handle;
    }

    const kvDriver = new SqliteKvDriver(this.willowDb, spaceDid);
    const payloadDriver = new DiskPayloadDriver(this.payloadsDir, spaceDid, this.schemes.payload, {
      selfHealCorruptPayloads: this.selfHealCorruptPayloads,
    });
    const entryDriver = new EntryDriverKvStore({
      kvDriver,
      namespaceScheme: this.schemes.namespace,
      subspaceScheme: this.schemes.subspace,
      pathScheme: this.schemes.path,
      payloadScheme: this.schemes.payload,
      fingerprintScheme: this.schemes.fingerprint,
      getPayloadLength: (digest) => payloadDriver.length(digest),
    });

    const store = new WillowSpaceStore({
      spaceDid,
      entryDriver,
      payloadDriver,
      maxClockSkewMs: this.maxClockSkewMs,
      nowMs: this.nowMs,
    });

    handle = { store, kvDriver, payloadDriver };
    this.handles.set(spaceDid, handle);
    return handle;
  }

  public async exportSpaceArchive(spaceDid: string): Promise<Uint8Array> {
    return this.withSpaceLock(spaceDid, async () => {
      const { store } = this.getHandle(spaceDid);
      return store.exportArchive();
    });
  }

  public async getPublicEntry(spaceDid: string, entryPath: string) {
    const { store } = this.getHandle(spaceDid);
    return store.get(entryPath);
  }

  public async listPublicEntries(spaceDid: string, prefix: string) {
    const { store } = this.getHandle(spaceDid);
    return store.list({ prefix });
  }

  public async loadMaterializedControlState(spaceDid: string): Promise<MaterializedSpaceState | null> {
    return this.withSpaceLock(spaceDid, async () => {
      const { store } = this.getHandle(spaceDid);
      const entries = await store.list({ prefix: '/_meta/control' });
      if (entries.length === 0) {
        return null;
      }
      const events: ControlEvent[] = entries.map((e) =>
        ControlEventSchema.parse(JSON.parse(bytesToUtf8(e.bytes))),
      );
      return replayControlLog(events);
    });
  }

  public async isAuthorizedSpaceMember(spaceDid: string, actorDid: string): Promise<boolean> {
    const state = await this.loadMaterializedControlState(spaceDid);
    if (!state) {
      // Allow spaceDid itself before genesis is synced
      return actorDid === spaceDid;
    }
    return state.members.has(actorDid) && !state.revokedDids.has(actorDid);
  }

  public async measureSpacePhysicalBytes(spaceDid: string): Promise<number> {
    const { payloadDriver, store } = this.getHandle(spaceDid);
    const diskPayloadBytes = await payloadDriver.computeDiskBytes();
    const metrics = await store.getStorageMetrics();
    // Use real on-disk payload bytes plus lightweight entry metadata estimate
    const metadataOverhead = Math.max(0, metrics.physicalBytes - metrics.logicalBytes);
    return diskPayloadBytes + metadataOverhead;
  }

  /**
   * Verifies Control Log authorization and per-account NVMe quota BEFORE committing an incoming
   * Willow archive into the blind seeder. Always permits pure delete/prune archives even when
   * an account is at or over 100% quota so users can reclaim disk space.
   */
  public async ingestArchiveWithQuota(
    spaceDid: string,
    accountId: string,
    archiveBytes: Uint8Array,
    capabilityCaps?: readonly CapabilityGrant[],
  ): Promise<IngestArchiveResult> {
    return this.withSpaceLock(spaceDid, () =>
      this.ingestArchiveWithQuotaUnlocked(spaceDid, accountId, archiveBytes, capabilityCaps),
    );
  }

  private async ingestArchiveWithQuotaUnlocked(
    spaceDid: string,
    accountId: string,
    archiveBytes: Uint8Array,
    capabilityCaps?: readonly CapabilityGrant[],
  ): Promise<IngestArchiveResult> {
    const spaceRow = this.controlDb.findSpaceByDid(spaceDid);
    if (!spaceRow || spaceRow.account_id !== accountId || spaceRow.status !== 'active') {
      return {
        ok: false,
        code: 'SPACE_NOT_FOUND',
        message: 'Space is not registered to this account or is inactive.',
      };
    }

    const quota = this.controlDb.getAccountQuota(accountId);
    if (!quota) {
      return {
        ok: false,
        code: 'SPACE_NOT_FOUND',
        message: 'Account not found.',
      };
    }

    if (archiveBytes.byteLength > this.maxArchiveBytes) {
      return {
        ok: false,
        code: 'INVALID_ARCHIVE',
        message: `Archive exceeds maximum allowed size (${this.maxArchiveBytes} bytes).`,
      };
    }

    let preview: ArchivePreview;
    try {
      preview = JSON.parse(bytesToUtf8(archiveBytes)) as ArchivePreview;
      if (
        preview.version !== 1 ||
        preview.spaceDid !== spaceDid ||
        !Array.isArray(preview.records)
      ) {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: 'Archive version, spaceDid, or records array is invalid.',
        };
      }
    } catch {
      return {
        ok: false,
        code: 'INVALID_ARCHIVE',
        message: 'Malformed archive payload.',
      };
    }

    if (preview.records.length > this.maxArchiveRecords) {
      return {
        ok: false,
        code: 'INVALID_ARCHIVE',
        message: `Archive exceeds maximum allowed record count (${this.maxArchiveRecords}).`,
      };
    }

    const handle = this.getHandle(spaceDid);

    // 1. Validate Control Log consistency, canonical paths, timestamp bounds, & writer authorization
    const existingControlEntries = await handle.store.list({ prefix: '/_meta/control' });
    const existingControlByPath = new Map(existingControlEntries.map((e) => [e.path, e]));
    const mergedControlByPath = new Map<string, ControlEvent>();
    for (const entry of existingControlEntries) {
      mergedControlByPath.set(
        entry.path,
        ControlEventSchema.parse(JSON.parse(bytesToUtf8(entry.bytes))),
      );
    }

    const maxAllowedTs = Number.isFinite(this.maxClockSkewMs)
      ? BigInt(this.nowMs()) + BigInt(Math.max(0, Math.trunc(this.maxClockSkewMs)))
      : null;

    const decodedRecords: Array<{
      record: ArchiveRecordPreview;
      normalizedPath: string;
      timestamp: bigint;
      payloadBytes: Uint8Array;
    }> = [];
    for (const record of preview.records) {
      let normalizedPath: string;
      try {
        normalizedPath = willowPathToStringPath(stringPathToWillowPath(record.path));
      } catch (err) {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: `Invalid path "${record.path}": ${err instanceof Error ? err.message : 'invalid path'}`,
        };
      }

      let payloadBytes: Uint8Array;
      try {
        payloadBytes = fromBase64Url(record.payloadBase64);
      } catch {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: `Invalid base64url payload for path "${normalizedPath}".`,
        };
      }

      let recordTs: bigint;
      try {
        recordTs = BigInt(record.timestamp);
      } catch {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: `Invalid timestamp for path "${normalizedPath}".`,
        };
      }
      if (recordTs < 0n || recordTs > MAX_UINT64) {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: `Timestamp for path "${normalizedPath}" is outside uint64 bounds.`,
        };
      }
      if (maxAllowedTs !== null && recordTs > maxAllowedTs) {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: `Timestamp for path "${normalizedPath}" exceeds allowed future clock skew.`,
        };
      }

      if (payloadBytes.byteLength === 0 && wouldPruneControlLog(normalizedPath)) {
        return {
          ok: false,
          code: 'INVALID_ARCHIVE',
          message: `Control Log path "${normalizedPath}" is append-only and cannot be deleted or pruned.`,
        };
      }

      decodedRecords.push({ record, normalizedPath, timestamp: recordTs, payloadBytes });

      if (normalizedPath.startsWith(CONTROL_PREFIX) && payloadBytes.byteLength > 0) {
        const existingControl = existingControlByPath.get(normalizedPath);
        if (existingControl) {
          const incomingHash = toBase64Url(await sha256(payloadBytes));
          if (incomingHash !== existingControl.hash) {
            return {
              ok: false,
              code: 'INVALID_ARCHIVE',
              message: `Cannot overwrite committed Control Log entry at "${normalizedPath}".`,
            };
          }
        }
        try {
          const parsedEvent = ControlEventSchema.parse(JSON.parse(bytesToUtf8(payloadBytes)));
          const expectedPath = canonicalControlEventPath(parsedEvent.seq);
          if (normalizedPath !== expectedPath) {
            return {
              ok: false,
              code: 'INVALID_ARCHIVE',
              message: `Non-canonical Control Log path "${normalizedPath}" (expected "${expectedPath}").`,
            };
          }
          mergedControlByPath.set(normalizedPath, parsedEvent);
        } catch (err) {
          return {
            ok: false,
            code: 'INVALID_ARCHIVE',
            message: `Invalid control event at "${normalizedPath}": ${err instanceof Error ? err.message : 'parse error'}`,
          };
        }
      }
    }

    const existingEntries = await handle.store.list({ prefix: '/' });
    const existingByPath = new Map(existingEntries.map((e) => [e.path, e]));

    // Include 0-byte tombstones and all subspaces from the full committed archive so
    // re-echoed historical records/tombstones are never misclassified as new writes.
    const existingCommittedTsByAuthorPath = new Map<string, bigint>();
    try {
      const currentArchive = JSON.parse(
        bytesToUtf8(await handle.store.exportArchive()),
      ) as ArchivePreview;
      if (Array.isArray(currentArchive.records)) {
        for (const rec of currentArchive.records) {
          const key = `${rec.path}\0${rec.subspaceDid}`;
          const ts = BigInt(rec.timestamp);
          const prev = existingCommittedTsByAuthorPath.get(key);
          if (prev === undefined || ts > prev) {
            existingCommittedTsByAuthorPath.set(key, ts);
          }
        }
      }
    } catch {
      // Fallback to live entries if archive export fails
    }

    if (mergedControlByPath.size === 0 && decodedRecords.length > 0) {
      return {
        ok: false,
        code: 'UNAUTHORIZED_WRITER',
        message: 'Archive cannot be ingested before Space Control Log (space.genesis) is initialized.',
      };
    }

    let resultingState: MaterializedSpaceState | null = null;
    if (mergedControlByPath.size > 0) {
      const sortedEvents = [...mergedControlByPath.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([, ev]) => ev);
      try {
        resultingState = await replayControlLog(sortedEvents);
      } catch (err) {
        return {
          ok: false,
          code: 'UNAUTHORIZED_WRITER',
          message: `Control log verification failed: ${err instanceof Error ? err.message : 'invalid control log'}`,
        };
      }

      if (resultingState.spaceDid !== spaceDid) {
        return {
          ok: false,
          code: 'UNAUTHORIZED_WRITER',
          message: 'Control log spaceDid does not match target Space.',
        };
      }

      for (const { record, normalizedPath, timestamp } of decodedRecords) {
        // Historical entries (including 0-byte tombstones) already committed by the same
        // author remain valid; enforce active-member & capability scope strictly on new/updated writes.
        const committedTs = existingCommittedTsByAuthorPath.get(
          `${normalizedPath}\0${record.subspaceDid}`,
        );
        if (committedTs !== undefined && timestamp <= committedTs) {
          continue;
        }
        const existing = existingByPath.get(normalizedPath);
        const alreadyCommittedBySameAuthor =
          existing !== undefined &&
          existing.authorDid === record.subspaceDid &&
          timestamp <= BigInt(existing.timestamp);
        if (alreadyCommittedBySameAuthor) {
          continue;
        }

        const writeCheck = checkSpaceDataWrite(resultingState, record.subspaceDid, normalizedPath);
        if (!writeCheck.allowed) {
          return {
            ok: false,
            code: writeCheck.code,
            message: writeCheck.reason,
          };
        }

        if (
          capabilityCaps &&
          !isPathCoveredByCapabilities(normalizedPath, capabilityCaps, 'app/write')
        ) {
          return {
            ok: false,
            code: 'UNAUTHORIZED_WRITER',
            message: `Capability token does not authorize writes to path "${normalizedPath}".`,
          };
        }
      }
    }

    // 2. Estimate byte delta & enforce per-account NVMe quota (never blocking real deletes/prunes,
    //    while counting ghost 0-byte tombstones for nonexistent paths to prevent SQLite metadata floods!)

    let addedBytes = 0;
    let reclaimedEstimate = 0;
    let hasNonZeroWrite = false;
    const prunedPrefixes: string[] = [];

    for (const { record, normalizedPath, timestamp, payloadBytes } of decodedRecords) {
      const existing = existingByPath.get(normalizedPath);
      if (payloadBytes.byteLength === 0) {
        const committedTs = existingCommittedTsByAuthorPath.get(
          `${normalizedPath}\0${record.subspaceDid}`,
        );
        if (committedTs !== undefined && timestamp <= committedTs) {
          continue;
        }
        const matchesExisting =
          existing !== undefined ||
          [...existingByPath.keys()].some(
            (p) => normalizedPath === '/' || p === normalizedPath || p.startsWith(`${normalizedPath}/`),
          );
        if (matchesExisting) {
          prunedPrefixes.push(normalizedPath);
        } else {
          // Ghost 0-byte tombstone for a nonexistent path still consumes metadata bytes in SQLite
          hasNonZeroWrite = true;
          addedBytes += 160;
        }
        continue;
      }

      if (existing && timestamp <= BigInt(existing.timestamp)) {
        // Already stored or superseded; no additional bytes
        continue;
      }

      hasNonZeroWrite = true;
      const existingSize = existing ? existing.bytes.byteLength + 160 : 0;
      const incomingSize = payloadBytes.byteLength + 160;
      if (incomingSize > existingSize) {
        addedBytes += incomingSize - existingSize;
      } else {
        reclaimedEstimate += existingSize - incomingSize;
      }
    }

    const countedReclaimedPaths = new Set<string>();
    for (const prefix of prunedPrefixes) {
      for (const [existingPath, entry] of existingByPath.entries()) {
        if (
          !countedReclaimedPaths.has(existingPath) &&
          (prefix === '/' || existingPath === prefix || existingPath.startsWith(`${prefix}/`))
        ) {
          countedReclaimedPaths.add(existingPath);
          reclaimedEstimate += entry.bytes.byteLength + 160;
        }
      }
    }

    const projectedDelta = addedBytes - reclaimedEstimate;
    const projectedAccountUsage = quota.nvmeUsedBytes + projectedDelta;

    if (hasNonZeroWrite && projectedDelta > 0 && projectedAccountUsage > quota.nvmeLimitBytes) {
      return {
        ok: false,
        code: 'QUOTA_EXCEEDED',
        message: 'Account NVMe storage quota exceeded. Export & clear old records or upgrade plan.',
        nvmeUsedBytes: quota.nvmeUsedBytes,
        nvmeLimitBytes: quota.nvmeLimitBytes,
        requiredBytes: projectedAccountUsage,
      };
    }

    const spaceCapBytes =
      spaceRow.nvme_cap_bytes !== null && spaceRow.nvme_cap_bytes !== undefined
        ? Number(spaceRow.nvme_cap_bytes)
        : null;
    const projectedSpaceUsage = Number(spaceRow.nvme_used_bytes) + projectedDelta;
    if (
      hasNonZeroWrite &&
      projectedDelta > 0 &&
      spaceCapBytes !== null &&
      projectedSpaceUsage > spaceCapBytes
    ) {
      return {
        ok: false,
        code: 'QUOTA_EXCEEDED',
        message: 'Conversation Space NVMe cap exceeded. Prune old messages to free space.',
        nvmeUsedBytes: Number(spaceRow.nvme_used_bytes),
        nvmeLimitBytes: spaceCapBytes,
        requiredBytes: projectedSpaceUsage,
      };
    }

    // 3. Ingest into persistent WillowSpaceStore (verifies Ed25519 signatures + SHA-256 digests + prunes)
    try {
      await handle.store.importArchive(archiveBytes, 'remote');
    } catch (err) {
      return {
        ok: false,
        code: 'INVALID_ARCHIVE',
        message: err instanceof Error ? err.message : 'Failed to ingest archive.',
      };
    }

    // 4. Sweep unreferenced payloads (preserving both live payload & authToken digests) and update NVMe usage
    const liveArchive = await handle.store.exportArchive();
    await sweepUnreferencedPayloadsFromArchive(liveArchive, handle.payloadDriver);

    const spaceNvmeBytes = await this.measureSpacePhysicalBytes(spaceDid);
    this.controlDb.updateSpaceNvmeBytes(spaceDid, spaceNvmeBytes);
    const updatedQuota = this.controlDb.getAccountQuota(accountId)!;

    return {
      ok: true,
      nvmeUsedBytes: updatedQuota.nvmeUsedBytes,
      nvmeLimitBytes: updatedQuota.nvmeLimitBytes,
      spaceNvmeBytes,
      mergedArchive: liveArchive,
    };
  }

  /**
   * Sweeps unreferenced payloads, compacts SQLite pages (`PRAGMA incremental_vacuum`),
   * and recalculates exact physical NVMe disk usage for a Space.
   */
  public async compactSpace(spaceDid: string, accountId: string): Promise<{
    reclaimedBytes: number;
    nvmeUsedBytes: number;
    nvmeLimitBytes: number;
  }> {
    const spaceBefore = this.controlDb.findSpaceByDid(spaceDid);
    const bytesBefore = spaceBefore?.nvme_used_bytes ?? 0;

    const handle = this.getHandle(spaceDid);
    const liveArchive = await handle.store.exportArchive();
    await sweepUnreferencedPayloadsFromArchive(liveArchive, handle.payloadDriver);

    try {
      this.willowDb.exec('PRAGMA incremental_vacuum;');
    } catch {
      // Safe no-op on in-memory databases
    }

    const bytesAfter = await this.measureSpacePhysicalBytes(spaceDid);
    this.controlDb.updateSpaceNvmeBytes(spaceDid, bytesAfter);
    const quota = this.controlDb.getAccountQuota(accountId)!;

    return {
      reclaimedBytes: Math.max(0, bytesBefore - bytesAfter),
      nvmeUsedBytes: quota.nvmeUsedBytes,
      nvmeLimitBytes: quota.nvmeLimitBytes,
    };
  }

  public async purgeSpaceData(spaceDid: string): Promise<void> {
    const handle = this.getHandle(spaceDid);
    await handle.kvDriver.clear();
    await handle.payloadDriver.purgeAll();
    await handle.store.close();
    this.handles.delete(spaceDid);
    this.controlDb.updateSpaceNvmeBytes(spaceDid, 0);
  }

  public backupDatabaseTo(destPath: string): void {
    vacuumSqliteInto(this.willowDb, destPath);
  }

  public async close(): Promise<void> {
    for (const handle of this.handles.values()) {
      await handle.store.close();
    }
    this.handles.clear();
    this.willowDb.close();
  }
}
