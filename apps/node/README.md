# `@molecular/node` (`molecular-node`)

Companion Linux CLI & `systemd` P2P Storage and Sync Node for Molecular (Node.js 22+ LTS).

- Connects to your Habitat and joined Group Spaces as an authorized `device_did`.
- Speaks the same `P2pFileTransport` protocol as the browser over Node WebRTC (`werift`) and TLS WebSocket relay.
- Stores content-addressed `sha256` blobs on disk with `1h` / `1d` / `1w` deduplicated local snapshots.

---

## Requirements

- **Linux** (desktop, laptop, home server, or Raspberry Pi)
- **Node.js 22+ LTS** (`node:sqlite` and `fs.statfs` required)
- A regular, non-root Linux user account (`molecular-node` refuses to run as `root` unless `--allow-root` or `MOLECULAR_NODE_ALLOW_ROOT=1` is passed)

---

## Quick Start

```bash
# 1. Pair this machine (scan QR, open link, or enter 6-digit PIN in Settings -> Security)
molecular-node pair --url https://app.molpub.online

# Optional: encrypt keystore.json at rest during pairing
molecular-node pair --url https://app.molpub.online \
  --passphrase-file ~/.config/molecular-node/passphrase.txt \
  --encrypt-keystore

# 2. Inspect or adjust quotas and folder modes (interactive TUI)
molecular-node ui

# 3. Start the P2P sync & seeding daemon
molecular-node start
```

---

## CLI Reference

Global options:
- `--data-dir <dir>` — Local node state directory (default: `$MOLECULAR_NODE_DATA_DIR` or `~/.local/share/molecular-node`)
- `--passphrase-file <path>` — Read keystore passphrase from a `0600` file (or set `MOLECULAR_NODE_PASSPHRASE` / systemd `LoadCredential=molecular-passphrase:...`)
- `--allow-root` — Override root UID 0 refusal (not recommended)
- `--json` — Emit machine-readable JSON output

Key commands:
- `pair --url <serverUrl> [--app-url <webUrl>] [--label <name>] [--quota-gb <n>] [--encrypt-keystore]`
- `keystore encrypt|decrypt [--passphrase-file <path>]`
- `ui` — Interactive Terminal UI for quotas, folder sync modes, and snapshots
- `status` / `rename <newName>` / `verify`
- `config show`
- `config set-quota --category files|docs (--gb <n> | --mb <n>) [--scope habitat|<spaceDid>]`
- `config set-mode --category files|docs --mode protected|receive-only|two-way [--scope habitat|<spaceDid>] [--enable|--disable] [--yes]`
- `spaces list` / `groups list` / `groups card` / `groups join <inviteUrlOrCode>` / `groups remove <spaceDid>`
- `files list` / `files dedupe`
- `snapshots list` / `snapshots create [--tier hourly|daily|weekly]` / `snapshots restore <id> [--path <rel>] [--overwrite]`
- `locks list` / `unlock <relativePath>` / `lock <relativePath>` / `rm <relativePath> [--force]`
- `start [--quota-gb <n>] [--no-webrtc] [--sync-interval-sec <n>]`

---

## Safety & Security Notes

### Folder Sync Modes & Data Loss Risks
- **`protected` (default):** Working-tree files are materialized as read-only (`0444`) CoW reflinks (on Btrfs/XFS) or hardlinks to the content-addressed blob store. Local deletes stop local seeding without deleting from the Space.
  - **Never `chmod +w` a `0444` file manually**—always use `molecular-node unlock <path>` and `molecular-node lock <path>`.
- **`receive-only`:** Mirrors remote files locally; ignores local additions and deletions.
- **`two-way`:** **Dangerous if misused.** Deleting a file locally propagates deletion to the Space and all Group members, and disables `0444` protection. Requires explicit `--yes` confirmation in CLI and `[y/N]` in TUI.
- **Docs Sync (`DocsSyncEngine`):** Syncs `.md`, `.markdown`, and `.txt` files using **Last-Write-Wins (LWW)**. `unlock`/`lock` applies to `protected` Files; to edit synced Markdown Docs locally, switch the `docs` folder to `two-way` (`molecular-node config set-mode --category docs --mode two-way --yes`). Do not edit the same document simultaneously in a local OS editor and in the browser. Before overwriting a modified local file, `DocsSyncEngine` saves up to 5 rotating `.bak` copies under `.molecular-doc-backups/`.
- **Quota-driven snapshot eviction:** If local blob usage exceeds the configured quota, oldest snapshots (`1h`/`1d`/`1w`) are pruned first to reclaim space. Watch for quota/low-disk warnings in daemon logs and Web `/settings`.
- **Never share folders with other sync tools:** Do not map `syncRootDir` or Space folders to directories already managed by Syncthing, Dropbox, Nextcloud, or MEGA.

### Keystore Encryption & Zero-Day Hardening
- By default `keystore.json` is stored with `0600` permissions. For laptops/desktops or shared hosts, encrypt it at rest with `molecular-node keystore encrypt --passphrase-file <path>` (`scrypt` + `AES-256-GCM`).
- Use the hardened [`deploy/molecular-node.service.example`](./deploy/molecular-node.service.example) `systemd` unit (`ProtectSystem=strict`, `ProtectHome=tmpfs`, explicit `ReadWritePaths=`, `MemoryMax=512M`, `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`).
- For maximum filesystem isolation inside Node 22+, you can also launch with Node's `--permission` flag (`--allow-fs-read=... --allow-fs-write=...` scoped strictly to `dataDir` and `syncRootDir`).
- Pass `--no-webrtc` to disable peer-to-peer WebRTC (`werift`) if you only want TLS WebSocket sync via your helper server.
- If a device or host is compromised, **revoke its `device_did`** in the Web UI under **Settings -> Security** (which also rotates the Space epoch key).
