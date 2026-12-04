import type { DatabaseSync } from 'node:sqlite';

import { withTransaction } from './sqlite.js';

interface Migration {
  version: number;
  name: string;
  sql: string;
}

const CONTROL_PLANE_MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: '001_initial_control_plane',
    sql: `
      CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        auth_did TEXT NOT NULL UNIQUE,
        email TEXT UNIQUE,
        plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'starter', 'pro')),
        nvme_limit_bytes INTEGER NOT NULL,
        s3_limit_bytes INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS spaces (
        space_did TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        subdomain TEXT UNIQUE,
        custom_domain TEXT UNIQUE,
        nvme_used_bytes INTEGER NOT NULL DEFAULT 0,
        s3_used_bytes INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'takedown')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_spaces_account_id ON spaces(account_id);

      CREATE TABLE IF NOT EXISTS auth_challenges (
        nonce TEXT PRIMARY KEY,
        auth_did TEXT NOT NULL,
        origin TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires_at ON auth_challenges(expires_at);

      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        auth_did TEXT NOT NULL,
        mode TEXT NOT NULL CHECK (mode IN ('sovereign', 'custodial')),
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_account_id ON sessions(account_id);
      CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

      CREATE TABLE IF NOT EXISTS custodial_vaults (
        account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        custodial_did TEXT NOT NULL,
        envelope_key_id TEXT NOT NULL,
        wrapped_dek TEXT NOT NULL,
        vault_iv TEXT NOT NULL,
        vault_ciphertext TEXT NOT NULL,
        pin_wrapped_vault_json TEXT,
        magic_token_hash TEXT,
        magic_token_expires_at TEXT,
        revoked_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS inbox_buffer (
        id TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        envelope_json TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        received_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_inbox_buffer_space_did ON inbox_buffer(space_did, received_at);
      CREATE INDEX IF NOT EXISTS idx_inbox_buffer_expires_at ON inbox_buffer(expires_at);

      CREATE TABLE IF NOT EXISTS push_subscriptions (
        id TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        endpoint TEXT NOT NULL,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(space_did, endpoint)
      );
      CREATE INDEX IF NOT EXISTS idx_push_subscriptions_space_did ON push_subscriptions(space_did);

      CREATE TABLE IF NOT EXISTS media_assets (
        id TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        s3_key TEXT NOT NULL UNIQUE,
        public_url TEXT NOT NULL UNIQUE,
        content_type TEXT NOT NULL,
        visibility TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'encrypted-blob')),
        size_bytes INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_media_assets_space_did ON media_assets(space_did);

      CREATE TABLE IF NOT EXISTS media_upload_grants (
        grant_id TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        asset_id TEXT NOT NULL,
        s3_key TEXT NOT NULL,
        public_url TEXT NOT NULL,
        expected_content_type TEXT NOT NULL,
        max_bytes INTEGER NOT NULL,
        visibility TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'encrypted-blob')),
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_media_grants_expires_at ON media_upload_grants(expires_at);

      CREATE TABLE IF NOT EXISTS blocklist (
        kind TEXT NOT NULL CHECK (kind IN ('space_did', 'subdomain', 'account_id', 'ip')),
        value TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (kind, value)
      );

      CREATE TABLE IF NOT EXISTS admin_audit_log (
        id TEXT PRIMARY KEY,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 2,
    name: '002_handle_leases',
    sql: `
      CREATE TABLE IF NOT EXISTS handle_leases (
        handle TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('pathed_free', 'vanity_subdomain')),
        status TEXT NOT NULL CHECK (status IN ('reserved', 'active', 'grace', 'released')),
        owner_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        owner_did TEXT NOT NULL,
        target_space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        issued_at TEXT NOT NULL,
        expires_at TEXT,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_handle_leases_owner_account ON handle_leases(owner_account_id, status);
      CREATE INDEX IF NOT EXISTS idx_handle_leases_target_space ON handle_leases(target_space_did, status);
      CREATE INDEX IF NOT EXISTS idx_handle_leases_expires_at ON handle_leases(expires_at);

      CREATE TABLE IF NOT EXISTS handle_aliases (
        old_handle TEXT PRIMARY KEY,
        target_space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_handle_aliases_target_space ON handle_aliases(target_space_did);

      INSERT OR IGNORE INTO handle_leases (
        handle,
        kind,
        status,
        owner_account_id,
        owner_did,
        target_space_did,
        issued_at,
        expires_at,
        updated_at
      )
      SELECT
        s.subdomain,
        CASE WHEN a.plan_tier = 'free' THEN 'pathed_free' ELSE 'vanity_subdomain' END,
        'active',
        s.account_id,
        a.auth_did,
        s.space_did,
        s.created_at,
        NULL,
        s.updated_at
      FROM spaces s
      JOIN accounts a ON a.id = s.account_id
      WHERE s.status = 'active' AND s.subdomain IS NOT NULL;
    `,
  },
  {
    version: 3,
    name: '003_plan_vouchers',
    sql: `
      ALTER TABLE accounts ADD COLUMN plan_expires_at TEXT;

      CREATE TABLE IF NOT EXISTS plan_vouchers (
        id TEXT PRIMARY KEY,
        code_hash TEXT NOT NULL UNIQUE,
        code_prefix TEXT NOT NULL,
        plan_tier TEXT NOT NULL CHECK (plan_tier IN ('starter', 'pro')),
        duration_days INTEGER NOT NULL CHECK (duration_days > 0),
        note TEXT,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'redeemed', 'revoked')),
        redeemed_by_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
        redeemed_at TEXT,
        expires_at TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_plan_vouchers_status ON plan_vouchers(status, created_at);
    `,
  },
  {
    version: 4,
    name: '004_root_manifests',
    sql: `
      CREATE TABLE IF NOT EXISTS root_manifests (
        account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
        encrypted_manifest_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 5,
    name: '005_space_caps_and_kind',
    sql: `
      ALTER TABLE spaces ADD COLUMN kind TEXT NOT NULL DEFAULT 'homestead' CHECK (kind IN ('homestead', 'chat', 'group'));
      ALTER TABLE spaces ADD COLUMN nvme_cap_bytes INTEGER;
    `,
  },
  {
    version: 6,
    name: '006_chat_invite_handoffs',
    sql: `
      CREATE TABLE IF NOT EXISTS chat_invite_handoffs (
        token_hash TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        encrypted_invite_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_chat_invite_handoffs_expires_at ON chat_invite_handoffs(expires_at);
    `,
  },
  {
    version: 7,
    name: '007_device_pairing_handoffs',
    sql: `
      CREATE TABLE IF NOT EXISTS device_pairing_handoffs (
        token_hash TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        encrypted_bundle_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_device_pairing_handoffs_expires_at ON device_pairing_handoffs(expires_at);
    `,
  },
  {
    version: 8,
    name: '008_space_custom_template',
    sql: `
      ALTER TABLE spaces ADD COLUMN custom_template_id TEXT;
    `,
  },
  {
    version: 9,
    name: '009_custom_domain_verification',
    sql: `
      ALTER TABLE spaces ADD COLUMN custom_domain_status TEXT CHECK (custom_domain_status IN ('pending', 'verified', 'failed'));
      ALTER TABLE spaces ADD COLUMN custom_domain_verification_token TEXT;
      ALTER TABLE spaces ADD COLUMN custom_domain_verified_at TEXT;
      ALTER TABLE spaces ADD COLUMN custom_domain_last_checked_at TEXT;
      ALTER TABLE spaces ADD COLUMN custom_domain_last_error TEXT;
      UPDATE spaces
         SET custom_domain_status = 'verified',
             custom_domain_verified_at = updated_at
       WHERE custom_domain IS NOT NULL
         AND custom_domain_status IS NULL;
    `,
  },
  {
    version: 10,
    name: '010_post_likes',
    sql: `
      CREATE TABLE IF NOT EXISTS post_likes (
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        post_id TEXT NOT NULL,
        session_hash TEXT NOT NULL,
        ip_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (space_did, post_id, session_hash)
      );
      CREATE INDEX IF NOT EXISTS idx_post_likes_space_post ON post_likes(space_did, post_id);
      CREATE INDEX IF NOT EXISTS idx_post_likes_ip ON post_likes(space_did, post_id, ip_hash);
    `,
  },
  {
    version: 11,
    name: '011_post_comments',
    sql: `
      CREATE TABLE IF NOT EXISTS post_comments (
        id TEXT PRIMARY KEY,
        space_did TEXT NOT NULL REFERENCES spaces(space_did) ON DELETE CASCADE,
        post_id TEXT NOT NULL,
        author_did TEXT NOT NULL,
        author_label TEXT NOT NULL,
        author_handle TEXT,
        body TEXT NOT NULL,
        signature TEXT NOT NULL,
        nonce TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
        ip_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        moderated_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_post_comments_space_post_status
        ON post_comments(space_did, post_id, status, created_at);
      CREATE INDEX IF NOT EXISTS idx_post_comments_space_status
        ON post_comments(space_did, status, created_at);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_post_comments_nonce
        ON post_comments(space_did, post_id, author_did, nonce);
    `,
  },
];

export function runControlPlaneMigrations(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedStmt = db.prepare('SELECT version FROM schema_migrations');
  const applied = new Set(
    (appliedStmt.all() as Array<{ version: number }>).map((row) => row.version),
  );

  const insertMigration = db.prepare(
    'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
  );

  for (const migration of CONTROL_PLANE_MIGRATIONS) {
    if (applied.has(migration.version)) {
      continue;
    }
    withTransaction(db, () => {
      db.exec(migration.sql);
      insertMigration.run(migration.version, migration.name, new Date().toISOString());
    });
  }
}
