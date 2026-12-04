import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

import type {
  HandleLeaseKind,
  HandleLeaseStatus,
  PlanTier,
  QuotaStatus,
  SpaceKind,
} from '@molecular/protocol';

import { PLAN_TIER_PRESETS } from '../config.js';
import { runControlPlaneMigrations } from './migrations.js';
import { openSqliteDatabase, vacuumSqliteInto, withTransaction } from './sqlite.js';

export interface AccountRow {
  id: string;
  auth_did: string;
  email: string | null;
  plan_tier: PlanTier;
  nvme_limit_bytes: number;
  s3_limit_bytes: number;
  status: 'active' | 'suspended';
  plan_expires_at: string | null;
  created_at: string;
  updated_at: string;
}

export type PlanVoucherStatus = 'active' | 'redeemed' | 'revoked';

export interface PlanVoucherRow {
  id: string;
  code_hash: string;
  code_prefix: string;
  plan_tier: Exclude<PlanTier, 'free'>;
  duration_days: number;
  note: string | null;
  status: PlanVoucherStatus;
  redeemed_by_account_id: string | null;
  redeemed_at: string | null;
  expires_at: string | null;
  created_by: string;
  created_at: string;
}

export interface SpaceRow {
  space_did: string;
  account_id: string;
  kind: SpaceKind;
  nvme_cap_bytes: number | null;
  subdomain: string | null;
  custom_domain: string | null;
  custom_domain_status: 'pending' | 'verified' | 'failed' | null;
  custom_domain_verification_token: string | null;
  custom_domain_verified_at: string | null;
  custom_domain_last_checked_at: string | null;
  custom_domain_last_error: string | null;
  custom_template_id: string | null;
  nvme_used_bytes: number;
  s3_used_bytes: number;
  status: 'active' | 'takedown';
  created_at: string;
  updated_at: string;
}

export interface HandleLeaseRow {
  handle: string;
  kind: HandleLeaseKind;
  status: HandleLeaseStatus;
  owner_account_id: string;
  owner_did: string;
  target_space_did: string;
  issued_at: string;
  expires_at: string | null;
  updated_at: string;
}

export interface HandleAliasRow {
  old_handle: string;
  target_space_did: string;
  created_at: string;
}

export interface AuthChallengeRow {
  nonce: string;
  auth_did: string;
  origin: string;
  expires_at: string;
  created_at: string;
}

export type PostCommentStatus = 'pending' | 'approved' | 'rejected';

export interface PostCommentRow {
  id: string;
  space_did: string;
  post_id: string;
  author_did: string;
  author_label: string;
  author_handle: string | null;
  body: string;
  signature: string;
  nonce: string;
  status: PostCommentStatus;
  ip_hash: string;
  created_at: string;
  moderated_at: string | null;
}

export interface SessionRow {
  token_hash: string;
  account_id: string;
  auth_did: string;
  mode: 'sovereign' | 'custodial';
  expires_at: string;
  created_at: string;
}

export interface CustodialVaultRow {
  account_id: string;
  custodial_did: string;
  envelope_key_id: string;
  wrapped_dek: string;
  vault_iv: string;
  vault_ciphertext: string;
  pin_wrapped_vault_json: string | null;
  magic_token_hash: string | null;
  magic_token_expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface InboxBufferRow {
  id: string;
  space_did: string;
  envelope_json: string;
  size_bytes: number;
  received_at: string;
  expires_at: string;
}

export interface PushSubscriptionRow {
  id: string;
  space_did: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  created_at: string;
}

export interface MediaAssetRow {
  id: string;
  space_did: string;
  s3_key: string;
  public_url: string;
  content_type: string;
  visibility: 'public' | 'encrypted-blob';
  size_bytes: number;
  created_at: string;
}

export interface MediaUploadGrantRow {
  grant_id: string;
  space_did: string;
  account_id: string;
  asset_id: string;
  s3_key: string;
  public_url: string;
  expected_content_type: string;
  max_bytes: number;
  visibility: 'public' | 'encrypted-blob';
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

export type BlocklistKind = 'space_did' | 'subdomain' | 'account_id' | 'ip';

export interface BlocklistRow {
  kind: BlocklistKind;
  value: string;
  reason: string;
  created_at: string;
}

export interface RootManifestRow {
  account_id: string;
  revision: number;
  encrypted_manifest_json: string;
  updated_at: string;
}

export interface ChatInviteHandoffRow {
  token_hash: string;
  space_did: string;
  encrypted_invite_json: string;
  created_at: string;
  expires_at: string;
}

export interface DevicePairingHandoffRow {
  token_hash: string;
  space_did: string;
  encrypted_bundle_json: string;
  created_at: string;
  expires_at: string;
}

export interface AdminAuditLogRow {
  id: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  metadata_json: string;
  created_at: string;
}

export interface ServerStats {
  totalAccounts: number;
  activeAccounts: number;
  suspendedAccounts: number;
  totalSpaces: number;
  activeSpaces: number;
  takedownSpaces: number;
  totalNvmeUsedBytes: number;
  totalS3UsedBytes: number;
  pendingDropBoxItems: number;
  mediaAssetCount: number;
  blocklistCount: number;
  activeSessionCount: number;
}

export class ControlPlaneDb {
  public readonly db: DatabaseSync;

  constructor(dbPath: string) {
    this.db = openSqliteDatabase(dbPath);
    runControlPlaneMigrations(this.db);
  }

  public close(): void {
    this.db.close();
  }

  public backupDatabaseTo(destPath: string): void {
    vacuumSqliteInto(this.db, destPath);
  }

  // --- Blocklist ---

  public isBlocked(kind: BlocklistKind, value: string): boolean {
    const row = this.db
      .prepare('SELECT 1 FROM blocklist WHERE kind = ? AND value = ?')
      .get(kind, value);
    return row !== undefined;
  }

  public addToBlocklist(kind: BlocklistKind, value: string, reason: string): void {
    this.db
      .prepare(
        `INSERT INTO blocklist (kind, value, reason, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(kind, value) DO UPDATE SET reason = excluded.reason`,
      )
      .run(kind, value, reason, new Date().toISOString());
  }

  public listBlocklist(options: { kind?: BlocklistKind; limit?: number } = {}): BlocklistRow[] {
    const limit = Math.max(1, Math.min(options.limit ?? 200, 1000));
    if (options.kind) {
      return this.db
        .prepare('SELECT * FROM blocklist WHERE kind = ? ORDER BY created_at DESC LIMIT ?')
        .all(options.kind, limit) as unknown as BlocklistRow[];
    }
    return this.db
      .prepare('SELECT * FROM blocklist ORDER BY created_at DESC LIMIT ?')
      .all(limit) as unknown as BlocklistRow[];
  }

  public removeFromBlocklist(kind: BlocklistKind, value: string): boolean {
    const result = this.db
      .prepare('DELETE FROM blocklist WHERE kind = ? AND value = ?')
      .run(kind, value);
    return Number(result.changes) > 0;
  }

  // --- Accounts ---

  public findAccountById(id: string): AccountRow | null {
    const row = this.db.prepare('SELECT * FROM accounts WHERE id = ?').get(id) as
      | AccountRow
      | undefined;
    return row ?? null;
  }

  public findAccountByAuthDid(authDid: string): AccountRow | null {
    const row = this.db.prepare('SELECT * FROM accounts WHERE auth_did = ?').get(authDid) as
      | AccountRow
      | undefined;
    return row ?? null;
  }

  public findAccountByEmail(email: string): AccountRow | null {
    const row = this.db
      .prepare('SELECT * FROM accounts WHERE email = ?')
      .get(email.toLowerCase()) as AccountRow | undefined;
    return row ?? null;
  }

  public createOrGetAccountByAuthDid(options: {
    authDid: string;
    email?: string | null;
    nvmeLimitBytes: number;
    s3LimitBytes: number;
  }): AccountRow {
    const existing = this.findAccountByAuthDid(options.authDid);
    if (existing) {
      return existing;
    }

    const now = new Date().toISOString();
    const id = `acct_${crypto.randomUUID()}`;
    this.db
      .prepare(
        `INSERT INTO accounts (id, auth_did, email, plan_tier, nvme_limit_bytes, s3_limit_bytes, status, created_at, updated_at)
         VALUES (?, ?, ?, 'free', ?, ?, 'active', ?, ?)`,
      )
      .run(
        id,
        options.authDid,
        options.email ? options.email.toLowerCase() : null,
        options.nvmeLimitBytes,
        options.s3LimitBytes,
        now,
        now,
      );

    return this.findAccountById(id)!;
  }

  public updateAccountLimits(
    accountId: string,
    updates: { planTier?: PlanTier; nvmeLimitBytes?: number; s3LimitBytes?: number },
  ): AccountRow | null {
    const existing = this.findAccountById(accountId);
    if (!existing) {
      return null;
    }
    this.db
      .prepare(
        `UPDATE accounts
         SET plan_tier = ?, nvme_limit_bytes = ?, s3_limit_bytes = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        updates.planTier ?? existing.plan_tier,
        updates.nvmeLimitBytes ?? existing.nvme_limit_bytes,
        updates.s3LimitBytes ?? existing.s3_limit_bytes,
        new Date().toISOString(),
        accountId,
      );
    return this.findAccountById(accountId);
  }

  public setAccountStatus(accountId: string, status: 'active' | 'suspended'): AccountRow | null {
    const existing = this.findAccountById(accountId);
    if (!existing) {
      return null;
    }
    this.db
      .prepare('UPDATE accounts SET status = ?, updated_at = ? WHERE id = ?')
      .run(status, new Date().toISOString(), accountId);
    return this.findAccountById(accountId);
  }

  public listAccounts(
    options: {
      search?: string;
      status?: 'active' | 'suspended';
      limit?: number;
      offset?: number;
    } = {},
  ): AccountRow[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (options.status) {
      clauses.push('status = ?');
      params.push(options.status);
    }
    if (options.search && options.search.trim().length > 0) {
      const pattern = `%${options.search.trim().toLowerCase()}%`;
      clauses.push('(LOWER(id) LIKE ? OR LOWER(auth_did) LIKE ? OR LOWER(COALESCE(email, \'\')) LIKE ?)');
      params.push(pattern, pattern, pattern);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(options.limit ?? 100, 500));
    const offset = Math.max(0, options.offset ?? 0);
    params.push(limit, offset);

    return this.db
      .prepare(`SELECT * FROM accounts ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`)
      .all(...params) as unknown as AccountRow[];
  }

  public getAccountQuota(accountId: string): QuotaStatus | null {
    const account = this.findAccountById(accountId);
    if (!account) {
      return null;
    }
    const totals = this.db
      .prepare(
        `SELECT
           COALESCE(SUM(nvme_used_bytes), 0) AS nvme_used,
           COALESCE(SUM(s3_used_bytes), 0) AS s3_used
         FROM spaces
         WHERE account_id = ? AND status = 'active'`,
      )
      .get(accountId) as { nvme_used: number; s3_used: number };

    return {
      planTier: account.plan_tier,
      nvmeUsedBytes: Number(totals.nvme_used),
      nvmeLimitBytes: Number(account.nvme_limit_bytes),
      s3UsedBytes: Number(totals.s3_used),
      s3LimitBytes: Number(account.s3_limit_bytes),
    };
  }

  // --- Spaces ---

  public findSpaceByDid(spaceDid: string): SpaceRow | null {
    const row = this.db.prepare('SELECT * FROM spaces WHERE space_did = ?').get(spaceDid) as
      | SpaceRow
      | undefined;
    return row ?? null;
  }

  public findSpaceBySubdomain(subdomain: string): SpaceRow | null {
    const row = this.db
      .prepare('SELECT * FROM spaces WHERE subdomain = ?')
      .get(subdomain.toLowerCase()) as SpaceRow | undefined;
    return row ?? null;
  }

  public findSpaceByCustomDomain(domain: string): SpaceRow | null {
    const row = this.db
      .prepare('SELECT * FROM spaces WHERE custom_domain = ?')
      .get(domain.toLowerCase()) as SpaceRow | undefined;
    return row ?? null;
  }

  public setSpaceCustomTemplate(spaceDid: string, templateId: string | null): SpaceRow {
    const existing = this.findSpaceByDid(spaceDid);
    if (!existing) {
      throw new Error(`Space ${spaceDid} not found.`);
    }
    const normalized = templateId === null ? null : templateId.trim().toLowerCase();
    if (normalized !== null && !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(normalized)) {
      throw new Error(
        'Invalid custom_template_id. Use 1-64 lowercase letters, digits, hyphens, or underscores.',
      );
    }
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE spaces SET custom_template_id = ?, updated_at = ? WHERE space_did = ?')
      .run(normalized, now, spaceDid);
    return this.findSpaceByDid(spaceDid)!;
  }

  public listSpacesByAccount(accountId: string): SpaceRow[] {
    return this.db
      .prepare('SELECT * FROM spaces WHERE account_id = ? ORDER BY created_at ASC')
      .all(accountId) as unknown as SpaceRow[];
  }

  public listSpaces(
    options: {
      search?: string;
      status?: 'active' | 'takedown';
      accountId?: string;
      limit?: number;
      offset?: number;
    } = {},
  ): SpaceRow[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (options.status) {
      clauses.push('status = ?');
      params.push(options.status);
    }
    if (options.accountId) {
      clauses.push('account_id = ?');
      params.push(options.accountId);
    }
    if (options.search && options.search.trim().length > 0) {
      const pattern = `%${options.search.trim().toLowerCase()}%`;
      clauses.push(
        "(LOWER(space_did) LIKE ? OR LOWER(account_id) LIKE ? OR LOWER(COALESCE(subdomain, '')) LIKE ? OR LOWER(COALESCE(custom_domain, '')) LIKE ?)",
      );
      params.push(pattern, pattern, pattern, pattern);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(options.limit ?? 100, 500));
    const offset = Math.max(0, options.offset ?? 0);
    params.push(limit, offset);

    return this.db
      .prepare(`SELECT * FROM spaces ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`)
      .all(...params) as unknown as SpaceRow[];
  }

  public registerSpace(options: {
    spaceDid: string;
    accountId: string;
    subdomain?: string | null;
    kind?: SpaceKind;
    nvmeCapBytes?: number | null;
  }): SpaceRow {
    const now = new Date().toISOString();
    const subdomain = options.subdomain ? options.subdomain.toLowerCase() : null;
    const kind: SpaceKind = options.kind ?? 'homestead';
    const nvmeCapBytes =
      options.nvmeCapBytes !== undefined && options.nvmeCapBytes !== null
        ? Math.max(4_096, Math.floor(options.nvmeCapBytes))
        : null;
    this.db
      .prepare(
        `INSERT INTO spaces (space_did, account_id, kind, nvme_cap_bytes, subdomain, custom_domain, nvme_used_bytes, s3_used_bytes, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, NULL, 0, 0, 'active', ?, ?)`,
      )
      .run(options.spaceDid, options.accountId, kind, nvmeCapBytes, subdomain, now, now);

    return this.findSpaceByDid(options.spaceDid)!;
  }

  public updateSpaceNvmeBytes(spaceDid: string, nvmeUsedBytes: number): void {
    this.db
      .prepare('UPDATE spaces SET nvme_used_bytes = ?, updated_at = ? WHERE space_did = ?')
      .run(Math.max(0, Math.floor(nvmeUsedBytes)), new Date().toISOString(), spaceDid);
  }

  public recomputeSpaceS3Bytes(spaceDid: string): number {
    const row = this.db
      .prepare('SELECT COALESCE(SUM(size_bytes), 0) AS total FROM media_assets WHERE space_did = ?')
      .get(spaceDid) as { total: number };
    const total = Number(row.total);
    this.db
      .prepare('UPDATE spaces SET s3_used_bytes = ?, updated_at = ? WHERE space_did = ?')
      .run(total, new Date().toISOString(), spaceDid);
    return total;
  }

  public setSpaceStatus(spaceDid: string, status: 'active' | 'takedown'): void {
    this.db
      .prepare('UPDATE spaces SET status = ?, updated_at = ? WHERE space_did = ?')
      .run(status, new Date().toISOString(), spaceDid);
  }

  public unmapSpaceDomains(spaceDid: string): void {
    const now = new Date().toISOString();
    withTransaction(this.db, () => {
      this.db
        .prepare(
          `UPDATE spaces
              SET subdomain = NULL,
                  custom_domain = NULL,
                  custom_domain_status = NULL,
                  custom_domain_verification_token = NULL,
                  custom_domain_verified_at = NULL,
                  custom_domain_last_checked_at = NULL,
                  custom_domain_last_error = NULL,
                  updated_at = ?
            WHERE space_did = ?`,
        )
        .run(now, spaceDid);
      this.db
        .prepare(
          "UPDATE handle_leases SET status = 'released', updated_at = ? WHERE target_space_did = ? AND status != 'released'",
        )
        .run(now, spaceDid);
      this.db.prepare('DELETE FROM handle_aliases WHERE target_space_did = ?').run(spaceDid);
    });
  }

  public setSpaceCustomDomainPending(options: {
    spaceDid: string;
    domain: string;
    verificationToken: string;
    nowIso?: string;
  }): SpaceRow {
    const now = options.nowIso ?? new Date().toISOString();
    const normalized = options.domain.trim().toLowerCase();
    return withTransaction(this.db, () => {
      const existingOwner = this.findSpaceByCustomDomain(normalized);
      if (existingOwner && existingOwner.space_did !== options.spaceDid) {
        const err = new Error(`Custom domain "${normalized}" is already connected to another Space.`) as Error & {
          code?: string;
        };
        err.code = 'CUSTOM_DOMAIN_TAKEN';
        throw err;
      }

      const current = this.findSpaceByDid(options.spaceDid);
      if (!current) {
        const err = new Error('Space not found.') as Error & { code?: string };
        err.code = 'SPACE_NOT_FOUND';
        throw err;
      }

      // If the same domain is already attached to this space, preserve its token & verified status
      if (current.custom_domain === normalized) {
        if (!current.custom_domain_verification_token) {
          this.db
            .prepare(
              `UPDATE spaces
                  SET custom_domain_verification_token = ?,
                      custom_domain_status = COALESCE(custom_domain_status, 'pending'),
                      updated_at = ?
                WHERE space_did = ?`,
            )
            .run(options.verificationToken, now, options.spaceDid);
        }
        return this.findSpaceByDid(options.spaceDid)!;
      }

      this.db
        .prepare(
          `UPDATE spaces
              SET custom_domain = ?,
                  custom_domain_status = 'pending',
                  custom_domain_verification_token = ?,
                  custom_domain_verified_at = NULL,
                  custom_domain_last_checked_at = NULL,
                  custom_domain_last_error = NULL,
                  updated_at = ?
            WHERE space_did = ?`,
        )
        .run(normalized, options.verificationToken, now, options.spaceDid);

      return this.findSpaceByDid(options.spaceDid)!;
    });
  }

  public updateSpaceCustomDomainVerification(options: {
    spaceDid: string;
    status: 'verified' | 'failed';
    checkedAtIso: string;
    verifiedAtIso?: string | null;
    lastError?: string | null;
  }): SpaceRow | null {
    this.db
      .prepare(
        `UPDATE spaces
            SET custom_domain_status = ?,
                custom_domain_last_checked_at = ?,
                custom_domain_verified_at = CASE WHEN ? = 'verified' THEN COALESCE(?, custom_domain_verified_at) ELSE NULL END,
                custom_domain_last_error = ?,
                updated_at = ?
          WHERE space_did = ?`,
      )
      .run(
        options.status,
        options.checkedAtIso,
        options.status,
        options.verifiedAtIso ?? null,
        options.lastError ?? null,
        options.checkedAtIso,
        options.spaceDid,
      );
    return this.findSpaceByDid(options.spaceDid);
  }

  public setSpaceCustomDomainAdmin(options: {
    spaceDid: string;
    domain: string | null;
    verified: boolean;
    verificationToken?: string | null;
    nowIso?: string;
  }): SpaceRow {
    const now = options.nowIso ?? new Date().toISOString();
    return withTransaction(this.db, () => {
      const current = this.findSpaceByDid(options.spaceDid);
      if (!current) {
        const err = new Error('Space not found.') as Error & { code?: string };
        err.code = 'SPACE_NOT_FOUND';
        throw err;
      }

      if (options.domain === null) {
        this.db
          .prepare(
            `UPDATE spaces
                SET custom_domain = NULL,
                    custom_domain_status = NULL,
                    custom_domain_verification_token = NULL,
                    custom_domain_verified_at = NULL,
                    custom_domain_last_checked_at = NULL,
                    custom_domain_last_error = NULL,
                    updated_at = ?
              WHERE space_did = ?`,
          )
          .run(now, options.spaceDid);
        return this.findSpaceByDid(options.spaceDid)!;
      }

      const normalized = options.domain.trim().toLowerCase();
      const existingOwner = this.findSpaceByCustomDomain(normalized);
      if (existingOwner && existingOwner.space_did !== options.spaceDid) {
        const err = new Error(`Custom domain "${normalized}" is already connected to another Space.`) as Error & {
          code?: string;
        };
        err.code = 'CUSTOM_DOMAIN_TAKEN';
        throw err;
      }

      const status = options.verified ? 'verified' : 'pending';
      const verifiedAt = options.verified ? now : null;
      const token = options.verificationToken ?? current.custom_domain_verification_token ?? null;

      this.db
        .prepare(
          `UPDATE spaces
              SET custom_domain = ?,
                  custom_domain_status = ?,
                  custom_domain_verification_token = ?,
                  custom_domain_verified_at = ?,
                  custom_domain_last_checked_at = ?,
                  custom_domain_last_error = NULL,
                  updated_at = ?
            WHERE space_did = ?`,
        )
        .run(normalized, status, token, verifiedAt, options.verified ? now : null, now, options.spaceDid);

      return this.findSpaceByDid(options.spaceDid)!;
    });
  }

  public clearSpaceCustomDomain(spaceDid: string, nowIso: string = new Date().toISOString()): SpaceRow | null {
    this.db
      .prepare(
        `UPDATE spaces
            SET custom_domain = NULL,
                custom_domain_status = NULL,
                custom_domain_verification_token = NULL,
                custom_domain_verified_at = NULL,
                custom_domain_last_checked_at = NULL,
                custom_domain_last_error = NULL,
                updated_at = ?
          WHERE space_did = ?`,
      )
      .run(nowIso, spaceDid);
    return this.findSpaceByDid(spaceDid);
  }

  // --- Handle Leases & Redirect Aliases (ENS-style Subdomain Registry) ---

  public findHandleLease(handle: string): HandleLeaseRow | null {
    const row = this.db
      .prepare('SELECT * FROM handle_leases WHERE handle = ?')
      .get(handle.toLowerCase()) as HandleLeaseRow | undefined;
    return row ?? null;
  }

  public findActiveHandleLease(
    handle: string,
    nowIso: string = new Date().toISOString(),
  ): HandleLeaseRow | null {
    const row = this.db
      .prepare(
        `SELECT * FROM handle_leases
         WHERE handle = ?
           AND status IN ('reserved', 'active', 'grace')
           AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .get(handle.toLowerCase(), nowIso) as HandleLeaseRow | undefined;
    return row ?? null;
  }

  public findReservedVanityLeaseForSpace(
    spaceDid: string,
    nowIso: string = new Date().toISOString(),
  ): HandleLeaseRow | null {
    const row = this.db
      .prepare(
        `SELECT * FROM handle_leases
         WHERE target_space_did = ?
           AND kind = 'vanity_subdomain'
           AND status = 'reserved'
           AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY issued_at DESC
         LIMIT 1`,
      )
      .get(spaceDid, nowIso) as HandleLeaseRow | undefined;
    return row ?? null;
  }

  public countActiveReservationsForAccount(
    accountId: string,
    nowIso: string = new Date().toISOString(),
  ): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS count FROM handle_leases
         WHERE owner_account_id = ?
           AND status = 'reserved'
           AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .get(accountId, nowIso) as { count: number };
    return Number(row.count);
  }

  public listHandleLeasesBySpace(
    spaceDid: string,
    nowIso: string = new Date().toISOString(),
  ): HandleLeaseRow[] {
    return this.db
      .prepare(
        `SELECT * FROM handle_leases
         WHERE target_space_did = ?
           AND status IN ('reserved', 'active', 'grace')
           AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY issued_at DESC`,
      )
      .all(spaceDid, nowIso) as unknown as HandleLeaseRow[];
  }

  public upsertHandleLease(input: {
    handle: string;
    kind: HandleLeaseKind;
    status: Exclude<HandleLeaseStatus, 'released'>;
    ownerAccountId: string;
    ownerDid: string;
    targetSpaceDid: string;
    expiresAt: string | null;
    nowIso?: string;
  }): HandleLeaseRow {
    const normalized = input.handle.toLowerCase();
    const now = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO handle_leases (
           handle, kind, status, owner_account_id, owner_did, target_space_did, issued_at, expires_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(handle) DO UPDATE SET
           kind = excluded.kind,
           status = excluded.status,
           owner_account_id = excluded.owner_account_id,
           owner_did = excluded.owner_did,
           target_space_did = excluded.target_space_did,
           issued_at = excluded.issued_at,
           expires_at = excluded.expires_at,
           updated_at = excluded.updated_at`,
      )
      .run(
        normalized,
        input.kind,
        input.status,
        input.ownerAccountId,
        input.ownerDid,
        input.targetSpaceDid,
        now,
        input.expiresAt,
        now,
      );
    return this.findHandleLease(normalized)!;
  }

  public findHandleAlias(oldHandle: string): HandleAliasRow | null {
    const row = this.db
      .prepare('SELECT * FROM handle_aliases WHERE old_handle = ?')
      .get(oldHandle.toLowerCase()) as HandleAliasRow | undefined;
    return row ?? null;
  }

  /**
   * Atomically transitions a Space to a claimed paid vanity handle (`<handle>.sites.<domain>`).
   * - Preserves the space's previous handle (e.g. `cedar-kpm`) in `handle_aliases` so shared links 301-redirect.
   * - Releases any superseded reservation held by the space if it claims a different handle.
   * - Throws a structured error code (`HANDLE_RESERVED` | `SUBDOMAIN_TAKEN` | `SPACE_NOT_FOUND`) on conflict.
   */
  public claimVanityHandleForSpace(options: {
    spaceDid: string;
    accountId: string;
    ownerDid: string;
    newHandle: string;
    expiresAt?: string | null;
    nowIso?: string;
  }): { space: SpaceRow; previousHandle: string | null; lease: HandleLeaseRow } {
    const normalized = options.newHandle.toLowerCase();
    const now = options.nowIso ?? new Date().toISOString();

    return withTransaction(this.db, () => {
      const space = this.findSpaceByDid(options.spaceDid);
      if (!space || space.status !== 'active' || space.account_id !== options.accountId) {
        const err = new Error('Active Space not found for this account.') as Error & {
          code?: string;
        };
        err.code = 'SPACE_NOT_FOUND';
        throw err;
      }

      const existingSub = this.findSpaceBySubdomain(normalized);
      if (existingSub && existingSub.space_did !== space.space_did) {
        const err = new Error(`Handle "${normalized}" is already claimed.`) as Error & {
          code?: string;
        };
        err.code = 'SUBDOMAIN_TAKEN';
        throw err;
      }

      const existingAlias = this.findHandleAlias(normalized);
      if (existingAlias && existingAlias.target_space_did !== space.space_did) {
        const err = new Error(`Handle "${normalized}" is reserved as an active redirect alias.`) as Error & {
          code?: string;
        };
        err.code = 'SUBDOMAIN_TAKEN';
        throw err;
      }

      const activeLease = this.findActiveHandleLease(normalized, now);
      if (activeLease && activeLease.owner_account_id !== options.accountId) {
        const err = new Error(
          activeLease.status === 'reserved'
            ? `Handle "${normalized}" is currently reserved until ${activeLease.expires_at ?? 'expiry'}.`
            : `Handle "${normalized}" is already claimed.`,
        ) as Error & { code?: string; reservedUntil?: string | null };
        err.code = activeLease.status === 'reserved' ? 'HANDLE_RESERVED' : 'SUBDOMAIN_TAKEN';
        err.reservedUntil = activeLease.expires_at;
        throw err;
      }

      const previousHandle = space.subdomain;

      // Remove any old alias pointing to this exact newHandle for this space (re-claiming own old handle)
      this.db.prepare('DELETE FROM handle_aliases WHERE old_handle = ?').run(normalized);

      // Preserve the previous handle as a 301 redirect alias and release its old lease row
      if (previousHandle && previousHandle !== normalized) {
        this.db
          .prepare(
            `INSERT INTO handle_aliases (old_handle, target_space_did, created_at)
             VALUES (?, ?, ?)
             ON CONFLICT(old_handle) DO UPDATE SET target_space_did = excluded.target_space_did`,
          )
          .run(previousHandle, space.space_did, now);
        this.db
          .prepare(
            "UPDATE handle_leases SET status = 'released', updated_at = ? WHERE handle = ? AND target_space_did = ?",
          )
          .run(now, previousHandle, space.space_did);
      }

      // Release any other active reservations tied to this space (e.g. reserved "cedar", chose "cedar-studio")
      this.db
        .prepare(
          `UPDATE handle_leases
           SET status = 'released', updated_at = ?
           WHERE target_space_did = ? AND status = 'reserved' AND handle != ?`,
        )
        .run(now, space.space_did, normalized);

      this.db
        .prepare('UPDATE spaces SET subdomain = ?, updated_at = ? WHERE space_did = ?')
        .run(normalized, now, space.space_did);

      const lease = this.upsertHandleLease({
        handle: normalized,
        kind: 'vanity_subdomain',
        status: 'active',
        ownerAccountId: options.accountId,
        ownerDid: options.ownerDid,
        targetSpaceDid: space.space_did,
        expiresAt: options.expiresAt ?? null,
        nowIso: now,
      });

      return {
        space: this.findSpaceByDid(space.space_did)!,
        previousHandle,
        lease,
      };
    });
  }

  // --- Single-Use Plan Activation Vouchers ---

  public createPlanVoucher(input: {
    codeHash: string;
    codePrefix: string;
    planTier: Exclude<PlanTier, 'free'>;
    durationDays: number;
    note?: string | null;
    expiresAt?: string | null;
    createdBy: string;
    nowIso?: string;
  }): PlanVoucherRow {
    const id = `vch_${crypto.randomUUID().replace(/-/g, '')}`;
    const now = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO plan_vouchers (
           id, code_hash, code_prefix, plan_tier, duration_days, note, status,
           redeemed_by_account_id, redeemed_at, expires_at, created_by, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'active', NULL, NULL, ?, ?, ?)`,
      )
      .run(
        id,
        input.codeHash,
        input.codePrefix,
        input.planTier,
        Math.max(1, Math.floor(input.durationDays)),
        input.note?.trim() || null,
        input.expiresAt ?? null,
        input.createdBy,
        now,
      );
    return this.findPlanVoucherById(id)!;
  }

  public findPlanVoucherById(id: string): PlanVoucherRow | null {
    const row = this.db.prepare('SELECT * FROM plan_vouchers WHERE id = ?').get(id) as
      | PlanVoucherRow
      | undefined;
    return row ?? null;
  }

  public listPlanVouchers(
    options: { status?: PlanVoucherStatus; limit?: number } = {},
  ): PlanVoucherRow[] {
    const limit = Math.max(1, Math.min(options.limit ?? 100, 500));
    if (options.status) {
      return this.db
        .prepare('SELECT * FROM plan_vouchers WHERE status = ? ORDER BY created_at DESC LIMIT ?')
        .all(options.status, limit) as unknown as PlanVoucherRow[];
    }
    return this.db
      .prepare('SELECT * FROM plan_vouchers ORDER BY created_at DESC LIMIT ?')
      .all(limit) as unknown as PlanVoucherRow[];
  }

  public revokePlanVoucher(id: string): PlanVoucherRow | null {
    const existing = this.findPlanVoucherById(id);
    if (!existing) {
      return null;
    }
    if (existing.status !== 'active') {
      return existing;
    }
    this.db
      .prepare("UPDATE plan_vouchers SET status = 'revoked' WHERE id = ? AND status = 'active'")
      .run(id);
    return this.findPlanVoucherById(id);
  }

  /**
   * Atomically redeems a single-use activation voucher for an active account.
   * Prevents double-redemption and avoids downgrading a Pro account with a Starter code.
   */
  public redeemPlanVoucher(options: {
    codeHash: string;
    accountId: string;
    nowIso?: string;
  }): {
    voucher: PlanVoucherRow;
    planTier: Exclude<PlanTier, 'free'>;
    planExpiresAt: string;
    quota: QuotaStatus;
  } {
    const now = options.nowIso ?? new Date().toISOString();
    const nowMs = Date.parse(now);
    const tierRank: Record<PlanTier, number> = { free: 0, starter: 1, pro: 2 };

    return withTransaction(this.db, () => {
      const account = this.findAccountById(options.accountId);
      if (!account || account.status !== 'active') {
        const err = new Error('Active account not found.') as Error & { code?: string };
        err.code = 'ACCOUNT_NOT_FOUND';
        throw err;
      }

      const voucher = this.db
        .prepare('SELECT * FROM plan_vouchers WHERE code_hash = ?')
        .get(options.codeHash) as PlanVoucherRow | undefined;

      if (
        !voucher ||
        voucher.status !== 'active' ||
        voucher.redeemed_at !== null ||
        (voucher.expires_at !== null && voucher.expires_at <= now)
      ) {
        const err = new Error('Activation code is invalid, expired, or already used.') as Error & {
          code?: string;
        };
        err.code = 'VOUCHER_INVALID';
        throw err;
      }

      if (tierRank[account.plan_tier] > tierRank[voucher.plan_tier]) {
        const err = new Error(
          `Your account is already on ${account.plan_tier.toUpperCase()}, which is higher than this ${voucher.plan_tier.toUpperCase()} code.`,
        ) as Error & { code?: string };
        err.code = 'ALREADY_HIGHER_TIER';
        throw err;
      }

      const consumed = this.db
        .prepare(
          `UPDATE plan_vouchers
           SET status = 'redeemed', redeemed_by_account_id = ?, redeemed_at = ?
           WHERE id = ? AND status = 'active' AND redeemed_at IS NULL`,
        )
        .run(account.id, now, voucher.id);

      if (Number(consumed.changes) !== 1) {
        const err = new Error('Activation code is invalid, expired, or already used.') as Error & {
          code?: string;
        };
        err.code = 'VOUCHER_INVALID';
        throw err;
      }

      const preset = PLAN_TIER_PRESETS[voucher.plan_tier];
      const nextNvmeLimit = Math.max(Number(account.nvme_limit_bytes), preset.nvmeLimitBytes);
      const nextS3Limit = Math.max(Number(account.s3_limit_bytes), preset.s3LimitBytes);
      const baseExpiryMs =
        account.plan_expires_at && Date.parse(account.plan_expires_at) > nowMs
          ? Date.parse(account.plan_expires_at)
          : nowMs;
      const planExpiresAt = new Date(
        baseExpiryMs + voucher.duration_days * 24 * 60 * 60 * 1000,
      ).toISOString();

      this.db
        .prepare(
          `UPDATE accounts
           SET plan_tier = ?, nvme_limit_bytes = ?, s3_limit_bytes = ?, plan_expires_at = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(voucher.plan_tier, nextNvmeLimit, nextS3Limit, planExpiresAt, now, account.id);

      this.writeAuditLog({
        actor: `account:${account.id}`,
        action: 'account.voucher_redeem',
        targetType: 'account',
        targetId: account.id,
        metadata: {
          voucherId: voucher.id,
          codePrefix: voucher.code_prefix,
          previousPlanTier: account.plan_tier,
          planTier: voucher.plan_tier,
          durationDays: voucher.duration_days,
          planExpiresAt,
        },
      });

      return {
        voucher: this.findPlanVoucherById(voucher.id)!,
        planTier: voucher.plan_tier,
        planExpiresAt,
        quota: this.getAccountQuota(account.id)!,
      };
    });
  }

  // --- Auth Challenges & Sessions ---

  public createAuthChallenge(options: {
    nonce: string;
    authDid: string;
    origin: string;
    expiresAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO auth_challenges (nonce, auth_did, origin, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        options.nonce,
        options.authDid,
        options.origin,
        options.expiresAt,
        new Date().toISOString(),
      );
  }

  /**
   * Atomically consumes a challenge nonce (single-use) so replays are impossible.
   */
  public consumeAuthChallenge(nonce: string, authDid: string): AuthChallengeRow | null {
    return withTransaction(this.db, () => {
      const row = this.db
        .prepare('SELECT * FROM auth_challenges WHERE nonce = ? AND auth_did = ?')
        .get(nonce, authDid) as AuthChallengeRow | undefined;
      if (!row) {
        return null;
      }
      this.db.prepare('DELETE FROM auth_challenges WHERE nonce = ?').run(nonce);
      return row;
    });
  }

  public createSession(options: {
    tokenHash: string;
    accountId: string;
    authDid: string;
    mode: 'sovereign' | 'custodial';
    expiresAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO sessions (token_hash, account_id, auth_did, mode, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        options.tokenHash,
        options.accountId,
        options.authDid,
        options.mode,
        options.expiresAt,
        new Date().toISOString(),
      );
  }

  public findSessionByTokenHash(tokenHash: string): SessionRow | null {
    const row = this.db
      .prepare('SELECT * FROM sessions WHERE token_hash = ?')
      .get(tokenHash) as SessionRow | undefined;
    return row ?? null;
  }

  public deleteSession(tokenHash: string): void {
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }

  public deleteSessionsByAccount(accountId: string): number {
    const result = this.db.prepare('DELETE FROM sessions WHERE account_id = ?').run(accountId);
    return Number(result.changes);
  }

  // --- Custodial Vaults ---

  public findCustodialVault(accountId: string): CustodialVaultRow | null {
    const row = this.db
      .prepare('SELECT * FROM custodial_vaults WHERE account_id = ?')
      .get(accountId) as CustodialVaultRow | undefined;
    return row ?? null;
  }

  public upsertCustodialVault(options: {
    accountId: string;
    custodialDid: string;
    envelopeKeyId: string;
    wrappedDek: string;
    vaultIv: string;
    vaultCiphertext: string;
    pinWrappedVaultJson?: string | null;
  }): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO custodial_vaults (
           account_id, custodial_did, envelope_key_id, wrapped_dek, vault_iv, vault_ciphertext,
           pin_wrapped_vault_json, magic_token_hash, magic_token_expires_at, revoked_at, created_at, updated_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)
         ON CONFLICT(account_id) DO UPDATE SET
           custodial_did = excluded.custodial_did,
           envelope_key_id = excluded.envelope_key_id,
           wrapped_dek = excluded.wrapped_dek,
           vault_iv = excluded.vault_iv,
           vault_ciphertext = excluded.vault_ciphertext,
           pin_wrapped_vault_json = excluded.pin_wrapped_vault_json,
           revoked_at = NULL,
           updated_at = excluded.updated_at`,
      )
      .run(
        options.accountId,
        options.custodialDid,
        options.envelopeKeyId,
        options.wrappedDek,
        options.vaultIv,
        options.vaultCiphertext,
        options.pinWrappedVaultJson ?? null,
        now,
        now,
      );
  }

  public setMagicLinkToken(accountId: string, tokenHash: string, expiresAt: string): void {
    this.db
      .prepare(
        `UPDATE custodial_vaults
         SET magic_token_hash = ?, magic_token_expires_at = ?, updated_at = ?
         WHERE account_id = ?`,
      )
      .run(tokenHash, expiresAt, new Date().toISOString(), accountId);
  }

  public clearMagicLinkToken(accountId: string): void {
    this.db
      .prepare(
        `UPDATE custodial_vaults
         SET magic_token_hash = NULL, magic_token_expires_at = NULL, updated_at = ?
         WHERE account_id = ?`,
      )
      .run(new Date().toISOString(), accountId);
  }

  public setPinWrappedVault(accountId: string, pinWrappedVaultJson: string): void {
    this.db
      .prepare(
        `UPDATE custodial_vaults
         SET pin_wrapped_vault_json = ?,
             wrapped_dek = '',
             vault_iv = '',
             vault_ciphertext = '',
             updated_at = ?
         WHERE account_id = ?`,
      )
      .run(pinWrappedVaultJson, new Date().toISOString(), accountId);
  }

  public revokeCustodialVault(accountId: string, revokedAt: string): void {
    this.db
      .prepare(
        `UPDATE custodial_vaults
         SET wrapped_dek = '',
             vault_iv = '',
             vault_ciphertext = '',
             pin_wrapped_vault_json = NULL,
             magic_token_hash = NULL,
             magic_token_expires_at = NULL,
             revoked_at = ?,
             updated_at = ?
         WHERE account_id = ?`,
      )
      .run(revokedAt, revokedAt, accountId);
  }

  // --- Drop-Box Inbox Buffer ---

  public countPendingDropBox(spaceDid: string, nowIso: string = new Date().toISOString()): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS count FROM inbox_buffer WHERE space_did = ? AND expires_at > ?')
      .get(spaceDid, nowIso) as { count: number };
    return Number(row.count);
  }

  public insertDropBoxItem(options: {
    id: string;
    spaceDid: string;
    envelopeJson: string;
    sizeBytes: number;
    receivedAt: string;
    expiresAt: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO inbox_buffer (id, space_did, envelope_json, size_bytes, received_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        options.id,
        options.spaceDid,
        options.envelopeJson,
        options.sizeBytes,
        options.receivedAt,
        options.expiresAt,
      );
  }

  public listPendingDropBox(
    spaceDid: string,
    nowIso: string = new Date().toISOString(),
  ): InboxBufferRow[] {
    return this.db
      .prepare(
        `SELECT * FROM inbox_buffer
         WHERE space_did = ? AND expires_at > ?
         ORDER BY received_at ASC`,
      )
      .all(spaceDid, nowIso) as unknown as InboxBufferRow[];
  }

  public deleteDropBoxItem(spaceDid: string, itemId: string): boolean {
    const result = this.db
      .prepare('DELETE FROM inbox_buffer WHERE space_did = ? AND id = ?')
      .run(spaceDid, itemId);
    return Number(result.changes) > 0;
  }

  public deleteDropBoxItemsBySpace(spaceDid: string): number {
    const result = this.db
      .prepare('DELETE FROM inbox_buffer WHERE space_did = ?')
      .run(spaceDid);
    return Number(result.changes);
  }

  // --- Push Subscriptions ---

  public upsertPushSubscription(options: {
    spaceDid: string;
    endpoint: string;
    p256dh: string;
    auth: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO push_subscriptions (id, space_did, endpoint, p256dh, auth, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(space_did, endpoint) DO UPDATE SET
           p256dh = excluded.p256dh,
           auth = excluded.auth`,
      )
      .run(
        `push_${crypto.randomUUID()}`,
        options.spaceDid,
        options.endpoint,
        options.p256dh,
        options.auth,
        new Date().toISOString(),
      );
  }

  public listPushSubscriptions(spaceDid: string): PushSubscriptionRow[] {
    return this.db
      .prepare('SELECT * FROM push_subscriptions WHERE space_did = ?')
      .all(spaceDid) as unknown as PushSubscriptionRow[];
  }

  public deletePushSubscriptionById(id: string): void {
    this.db.prepare('DELETE FROM push_subscriptions WHERE id = ?').run(id);
  }

  public deletePushSubscriptionsBySpace(spaceDid: string): number {
    const result = this.db
      .prepare('DELETE FROM push_subscriptions WHERE space_did = ?')
      .run(spaceDid);
    return Number(result.changes);
  }

  // --- Media Grants & Assets ---

  public createMediaUploadGrant(grant: Omit<MediaUploadGrantRow, 'consumed_at' | 'created_at'>): void {
    this.db
      .prepare(
        `INSERT INTO media_upload_grants (
           grant_id, space_did, account_id, asset_id, s3_key, public_url,
           expected_content_type, max_bytes, visibility, expires_at, consumed_at, created_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .run(
        grant.grant_id,
        grant.space_did,
        grant.account_id,
        grant.asset_id,
        grant.s3_key,
        grant.public_url,
        grant.expected_content_type,
        grant.max_bytes,
        grant.visibility,
        grant.expires_at,
        new Date().toISOString(),
      );
  }

  public findMediaUploadGrant(grantId: string): MediaUploadGrantRow | null {
    const row = this.db
      .prepare('SELECT * FROM media_upload_grants WHERE grant_id = ?')
      .get(grantId) as MediaUploadGrantRow | undefined;
    return row ?? null;
  }

  /**
   * Atomically verifies quota, consumes the upload grant, records the media asset,
   * and updates the space's S3 usage. Returns false if quota would be exceeded or grant already used.
   */
  public commitMediaUpload(options: {
    grantId: string;
    contentType: string;
    finalSizeBytes: number;
  }): { ok: true; s3UsedBytes: number; s3LimitBytes: number } | { ok: false; reason: string } {
    return withTransaction(this.db, () => {
      const grant = this.findMediaUploadGrant(options.grantId);
      if (!grant) {
        return { ok: false, reason: 'Upload grant not found.' };
      }
      if (grant.consumed_at !== null) {
        return { ok: false, reason: 'Upload grant already consumed.' };
      }
      if (Date.parse(grant.expires_at) <= Date.now()) {
        return { ok: false, reason: 'Upload grant expired.' };
      }

      const quota = this.getAccountQuota(grant.account_id);
      if (!quota) {
        return { ok: false, reason: 'Account not found.' };
      }
      if (quota.s3UsedBytes + options.finalSizeBytes > quota.s3LimitBytes) {
        return { ok: false, reason: 'S3 storage quota exceeded.' };
      }

      const now = new Date().toISOString();
      this.db
        .prepare('UPDATE media_upload_grants SET consumed_at = ? WHERE grant_id = ?')
        .run(now, grant.grant_id);

      this.db
        .prepare(
          `INSERT INTO media_assets (id, space_did, s3_key, public_url, content_type, visibility, size_bytes, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          grant.asset_id,
          grant.space_did,
          grant.s3_key,
          grant.public_url,
          options.contentType,
          grant.visibility,
          options.finalSizeBytes,
          now,
        );

      this.recomputeSpaceS3Bytes(grant.space_did);
      const updatedQuota = this.getAccountQuota(grant.account_id)!;
      return {
        ok: true,
        s3UsedBytes: updatedQuota.s3UsedBytes,
        s3LimitBytes: updatedQuota.s3LimitBytes,
      };
    });
  }

  public findMediaAssetByPublicUrl(spaceDid: string, publicUrl: string): MediaAssetRow | null {
    const row = this.db
      .prepare('SELECT * FROM media_assets WHERE space_did = ? AND public_url = ?')
      .get(spaceDid, publicUrl) as MediaAssetRow | undefined;
    return row ?? null;
  }

  public deleteMediaAsset(spaceDid: string, assetId: string): boolean {
    return withTransaction(this.db, () => {
      const result = this.db
        .prepare('DELETE FROM media_assets WHERE space_did = ? AND id = ?')
        .run(spaceDid, assetId);
      if (Number(result.changes) === 0) {
        return false;
      }
      this.recomputeSpaceS3Bytes(spaceDid);
      return true;
    });
  }

  public listMediaAssetsBySpace(spaceDid: string): MediaAssetRow[] {
    return this.db
      .prepare('SELECT * FROM media_assets WHERE space_did = ? ORDER BY created_at DESC')
      .all(spaceDid) as unknown as MediaAssetRow[];
  }

  public deleteMediaAssetsBySpace(spaceDid: string): number {
    return withTransaction(this.db, () => {
      const result = this.db
        .prepare('DELETE FROM media_assets WHERE space_did = ?')
        .run(spaceDid);
      this.db.prepare('DELETE FROM media_upload_grants WHERE space_did = ?').run(spaceDid);
      this.recomputeSpaceS3Bytes(spaceDid);
      return Number(result.changes);
    });
  }

  // --- Audit & Periodic Sweeps ---

  public writeAuditLog(entry: {
    actor: string;
    action: string;
    targetType: string;
    targetId: string;
    metadata?: Record<string, unknown>;
  }): void {
    this.db
      .prepare(
        `INSERT INTO admin_audit_log (id, actor, action, target_type, target_id, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        `aud_${crypto.randomUUID()}`,
        entry.actor,
        entry.action,
        entry.targetType,
        entry.targetId,
        JSON.stringify(entry.metadata ?? {}),
        new Date().toISOString(),
      );
  }

  public listAuditLogs(
    options: { action?: string; targetId?: string; limit?: number } = {},
  ): AdminAuditLogRow[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (options.action && options.action.trim().length > 0) {
      clauses.push('action = ?');
      params.push(options.action.trim());
    }
    if (options.targetId && options.targetId.trim().length > 0) {
      clauses.push('target_id = ?');
      params.push(options.targetId.trim());
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(options.limit ?? 100, 500));
    params.push(limit);

    return this.db
      .prepare(`SELECT * FROM admin_audit_log ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params) as unknown as AdminAuditLogRow[];
  }

  public getServerStats(nowIso: string = new Date().toISOString()): ServerStats {
    const acct = this.db
      .prepare(
        `SELECT
           COUNT(*) AS total,
           COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active,
           COALESCE(SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END), 0) AS suspended
         FROM accounts`,
      )
      .get() as { total: number; active: number; suspended: number };

    const sp = this.db
      .prepare(
        `SELECT
           COUNT(*) AS total,
           COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active,
           COALESCE(SUM(CASE WHEN status = 'takedown' THEN 1 ELSE 0 END), 0) AS takedown,
           COALESCE(SUM(nvme_used_bytes), 0) AS nvme_bytes,
           COALESCE(SUM(s3_used_bytes), 0) AS s3_bytes
         FROM spaces`,
      )
      .get() as {
      total: number;
      active: number;
      takedown: number;
      nvme_bytes: number;
      s3_bytes: number;
    };

    const dropbox = this.db
      .prepare('SELECT COUNT(*) AS count FROM inbox_buffer WHERE expires_at > ?')
      .get(nowIso) as { count: number };
    const media = this.db.prepare('SELECT COUNT(*) AS count FROM media_assets').get() as {
      count: number;
    };
    const blocked = this.db.prepare('SELECT COUNT(*) AS count FROM blocklist').get() as {
      count: number;
    };
    const sessions = this.db
      .prepare('SELECT COUNT(*) AS count FROM sessions WHERE expires_at > ?')
      .get(nowIso) as { count: number };

    return {
      totalAccounts: Number(acct.total),
      activeAccounts: Number(acct.active),
      suspendedAccounts: Number(acct.suspended),
      totalSpaces: Number(sp.total),
      activeSpaces: Number(sp.active),
      takedownSpaces: Number(sp.takedown),
      totalNvmeUsedBytes: Number(sp.nvme_bytes),
      totalS3UsedBytes: Number(sp.s3_bytes),
      pendingDropBoxItems: Number(dropbox.count),
      mediaAssetCount: Number(media.count),
      blocklistCount: Number(blocked.count),
      activeSessionCount: Number(sessions.count),
    };
  }

  // --- Encrypted RootManifest Blind Sync (Spec 01 §5) ---

  public getRootManifest(accountId: string): RootManifestRow | null {
    const row = this.db
      .prepare('SELECT * FROM root_manifests WHERE account_id = ?')
      .get(accountId) as RootManifestRow | undefined;
    return row ?? null;
  }

  /**
   * Atomically stores an encrypted RootManifest blob with optimistic concurrency
   * (`expectedRevision` must match current revision, or 0 when creating).
   */
  public upsertRootManifest(input: {
    accountId: string;
    expectedRevision: number;
    encryptedManifestJson: string;
    nowIso?: string;
  }): { ok: true; row: RootManifestRow } | { ok: false; currentRevision: number } {
    const now = input.nowIso ?? new Date().toISOString();
    return withTransaction(this.db, () => {
      const existing = this.getRootManifest(input.accountId);
      const currentRevision = existing ? Number(existing.revision) : 0;

      if (currentRevision !== input.expectedRevision) {
        return { ok: false as const, currentRevision };
      }

      const nextRevision = currentRevision + 1;
      if (!existing) {
        this.db
          .prepare(
            `INSERT INTO root_manifests (account_id, revision, encrypted_manifest_json, updated_at)
             VALUES (?, ?, ?, ?)`,
          )
          .run(input.accountId, nextRevision, input.encryptedManifestJson, now);
      } else {
        this.db
          .prepare(
            `UPDATE root_manifests
             SET revision = ?, encrypted_manifest_json = ?, updated_at = ?
             WHERE account_id = ? AND revision = ?`,
          )
          .run(nextRevision, input.encryptedManifestJson, now, input.accountId, currentRevision);
      }

      const updated = this.getRootManifest(input.accountId)!;
      return { ok: true as const, row: updated };
    });
  }

  // --- Transient Blind Chat Invite Handoffs (Stage 6) ---

  public upsertChatInviteHandoff(input: {
    tokenHash: string;
    spaceDid: string;
    encryptedInviteJson: string;
    expiresAt: string;
    nowIso?: string;
  }): ChatInviteHandoffRow {
    const now = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO chat_invite_handoffs (token_hash, space_did, encrypted_invite_json, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(token_hash) DO UPDATE SET
           space_did = excluded.space_did,
           encrypted_invite_json = excluded.encrypted_invite_json,
           expires_at = excluded.expires_at`,
      )
      .run(input.tokenHash, input.spaceDid, input.encryptedInviteJson, now, input.expiresAt);
    return this.db
      .prepare('SELECT * FROM chat_invite_handoffs WHERE token_hash = ?')
      .get(input.tokenHash) as unknown as ChatInviteHandoffRow;
  }

  public findChatInviteHandoff(
    tokenHash: string,
    nowIso: string = new Date().toISOString(),
  ): ChatInviteHandoffRow | null {
    const row = this.db
      .prepare('SELECT * FROM chat_invite_handoffs WHERE token_hash = ? AND expires_at > ?')
      .get(tokenHash, nowIso) as ChatInviteHandoffRow | undefined;
    return row ?? null;
  }

  // --- Transient Single-Use Blind Device Pairing Handoffs (Stage 6.4a) ---

  public upsertDevicePairingHandoff(input: {
    tokenHash: string;
    spaceDid: string;
    encryptedBundleJson: string;
    expiresAt: string;
    nowIso?: string;
  }): DevicePairingHandoffRow {
    const now = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO device_pairing_handoffs (token_hash, space_did, encrypted_bundle_json, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(token_hash) DO UPDATE SET
           space_did = excluded.space_did,
           encrypted_bundle_json = excluded.encrypted_bundle_json,
           expires_at = excluded.expires_at`,
      )
      .run(input.tokenHash, input.spaceDid, input.encryptedBundleJson, now, input.expiresAt);
    return this.db
      .prepare('SELECT * FROM device_pairing_handoffs WHERE token_hash = ?')
      .get(input.tokenHash) as unknown as DevicePairingHandoffRow;
  }

  /**
   * Atomically reads and deletes a non-expired pairing handoff (single-use).
   */
  public consumeDevicePairingHandoff(
    tokenHash: string,
    nowIso: string = new Date().toISOString(),
  ): DevicePairingHandoffRow | null {
    return withTransaction(this.db, () => {
      const row = this.db
        .prepare('SELECT * FROM device_pairing_handoffs WHERE token_hash = ? AND expires_at > ?')
        .get(tokenHash, nowIso) as DevicePairingHandoffRow | undefined;
      if (!row) {
        return null;
      }
      this.db.prepare('DELETE FROM device_pairing_handoffs WHERE token_hash = ?').run(tokenHash);
      return row;
    });
  }

  // --- Public Post Likes (Session-deduplicated + IP-capped shim) ---

  public countPostLikes(spaceDid: string, postId: string): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM post_likes WHERE space_did = ? AND post_id = ?')
      .get(spaceDid, postId) as { cnt: number };
    return Number(row.cnt);
  }

  public listPostLikeCountsForSpace(spaceDid: string): Map<string, number> {
    const rows = this.db
      .prepare(
        'SELECT post_id, COUNT(*) AS cnt FROM post_likes WHERE space_did = ? GROUP BY post_id',
      )
      .all(spaceDid) as Array<{ post_id: string; cnt: number }>;
    const result = new Map<string, number>();
    for (const row of rows) {
      result.set(row.post_id, Number(row.cnt));
    }
    return result;
  }

  public hasSessionLikedPost(spaceDid: string, postId: string, sessionHash: string): boolean {
    const row = this.db
      .prepare(
        'SELECT 1 AS ok FROM post_likes WHERE space_did = ? AND post_id = ? AND session_hash = ?',
      )
      .get(spaceDid, postId, sessionHash) as { ok: number } | undefined;
    return Boolean(row);
  }

  /**
   * Atomically toggles a session's like on a post.
   * Always permits unliking; enforces `maxLikesPerIpPerPost` when adding a new like.
   */
  public togglePostLike(input: {
    spaceDid: string;
    postId: string;
    sessionHash: string;
    ipHash: string;
    maxLikesPerIpPerPost: number;
    nowIso?: string;
  }): { liked: boolean; count: number; ipLimited: boolean } {
    const now = input.nowIso ?? new Date().toISOString();
    return withTransaction(this.db, () => {
      const existing = this.db
        .prepare(
          'SELECT 1 AS ok FROM post_likes WHERE space_did = ? AND post_id = ? AND session_hash = ?',
        )
        .get(input.spaceDid, input.postId, input.sessionHash) as { ok: number } | undefined;

      if (existing) {
        this.db
          .prepare(
            'DELETE FROM post_likes WHERE space_did = ? AND post_id = ? AND session_hash = ?',
          )
          .run(input.spaceDid, input.postId, input.sessionHash);
        return {
          liked: false,
          count: this.countPostLikes(input.spaceDid, input.postId),
          ipLimited: false,
        };
      }

      const ipCountRow = this.db
        .prepare(
          'SELECT COUNT(*) AS cnt FROM post_likes WHERE space_did = ? AND post_id = ? AND ip_hash = ?',
        )
        .get(input.spaceDid, input.postId, input.ipHash) as { cnt: number };
      if (Number(ipCountRow.cnt) >= input.maxLikesPerIpPerPost) {
        return {
          liked: false,
          count: this.countPostLikes(input.spaceDid, input.postId),
          ipLimited: true,
        };
      }

      this.db
        .prepare(
          `INSERT INTO post_likes (space_did, post_id, session_hash, ip_hash, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(input.spaceDid, input.postId, input.sessionHash, input.ipHash, now);

      return {
        liked: true,
        count: this.countPostLikes(input.spaceDid, input.postId),
        ipLimited: false,
      };
    });
  }

  // --- Signed Public Post Comments ---

  public insertPostComment(input: {
    id: string;
    spaceDid: string;
    postId: string;
    authorDid: string;
    authorLabel: string;
    authorHandle?: string | null;
    body: string;
    signature: string;
    nonce: string;
    status: PostCommentStatus;
    ipHash: string;
    createdAt: string;
  }): PostCommentRow {
    this.db
      .prepare(
        `INSERT INTO post_comments (
           id, space_did, post_id, author_did, author_label, author_handle,
           body, signature, nonce, status, ip_hash, created_at, moderated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.id,
        input.spaceDid,
        input.postId,
        input.authorDid,
        input.authorLabel,
        input.authorHandle ?? null,
        input.body,
        input.signature,
        input.nonce,
        input.status,
        input.ipHash,
        input.createdAt,
        input.status === 'approved' ? input.createdAt : null,
      );
    return this.db
      .prepare('SELECT * FROM post_comments WHERE id = ?')
      .get(input.id) as unknown as PostCommentRow;
  }

  public listApprovedPostComments(
    spaceDid: string,
    postId: string,
    limit = 200,
  ): PostCommentRow[] {
    return this.db
      .prepare(
        `SELECT * FROM post_comments
         WHERE space_did = ? AND post_id = ? AND status = 'approved'
         ORDER BY created_at ASC
         LIMIT ?`,
      )
      .all(spaceDid, postId, limit) as unknown as PostCommentRow[];
  }

  public listPostCommentsForSpace(
    spaceDid: string,
    status?: PostCommentStatus,
    limit = 200,
  ): PostCommentRow[] {
    if (status) {
      return this.db
        .prepare(
          `SELECT * FROM post_comments
           WHERE space_did = ? AND status = ?
           ORDER BY created_at DESC
           LIMIT ?`,
        )
        .all(spaceDid, status, limit) as unknown as PostCommentRow[];
    }
    return this.db
      .prepare(
        `SELECT * FROM post_comments
         WHERE space_did = ?
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .all(spaceDid, limit) as unknown as PostCommentRow[];
  }

  public moderatePostComment(
    spaceDid: string,
    commentId: string,
    status: 'approved' | 'rejected',
    nowIso: string = new Date().toISOString(),
  ): PostCommentRow | null {
    const res = this.db
      .prepare(
        `UPDATE post_comments
         SET status = ?, moderated_at = ?
         WHERE space_did = ? AND id = ?`,
      )
      .run(status, nowIso, spaceDid, commentId);
    if (Number(res.changes) === 0) {
      return null;
    }
    return this.db
      .prepare('SELECT * FROM post_comments WHERE space_did = ? AND id = ?')
      .get(spaceDid, commentId) as unknown as PostCommentRow;
  }

  public deletePostComment(spaceDid: string, commentId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM post_comments WHERE space_did = ? AND id = ?')
      .run(spaceDid, commentId);
    return Number(res.changes) > 0;
  }

  public sweepExpired(nowIso: string = new Date().toISOString()): {
    challenges: number;
    sessions: number;
    inboxItems: number;
    mediaGrants: number;
    handleLeases: number;
  } {
    this.db.prepare('DELETE FROM device_pairing_handoffs WHERE expires_at <= ?').run(nowIso);
    this.db.prepare('DELETE FROM chat_invite_handoffs WHERE expires_at <= ?').run(nowIso);
    const challenges = Number(
      this.db.prepare('DELETE FROM auth_challenges WHERE expires_at <= ?').run(nowIso).changes,
    );
    const sessions = Number(
      this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso).changes,
    );
    const inboxItems = Number(
      this.db.prepare('DELETE FROM inbox_buffer WHERE expires_at <= ?').run(nowIso).changes,
    );
    this.db.prepare('DELETE FROM chat_invite_handoffs WHERE expires_at <= ?').run(nowIso);
    const mediaGrants = Number(
      this.db.prepare('DELETE FROM media_upload_grants WHERE expires_at <= ?').run(nowIso).changes,
    );
    const handleLeases = Number(
      this.db
        .prepare(
          `UPDATE handle_leases
           SET status = 'released', updated_at = ?
           WHERE status IN ('reserved', 'grace') AND expires_at IS NOT NULL AND expires_at <= ?`,
        )
        .run(nowIso, nowIso).changes,
    );
    return { challenges, sessions, inboxItems, mediaGrants, handleLeases };
  }
}
