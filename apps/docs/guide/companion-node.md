# Companion Sync Node (`molecular-node`)

The **Companion Sync Node** (`@molecular/node` / `molecular-node`) is an optional Linux CLI and `systemd` daemon that runs on your computer, home server, or Raspberry Pi to give your Molecular Habitat and Group Spaces **24/7 P2P file seeding**, **large local folder sync (100 GB+)**, **automatic local snapshots**, and **Markdown Docs folder sync**.

::: tip Browser vs. Companion Node
- **Browser P2P Disk** works with zero install, but only seeds while a browser tab is open and is subject to browser storage limits.
- **Companion Sync Node** runs in the background as a standard authorized Space peer (`device_did`), keeping your files available across devices even when your browser is closed.
- **Public Storefront media boundary:** Public storefront images remain on hosted S3/R2 so visitors and mobile WebViews can always load them over HTTPS even if your home node is asleep.
:::

---

## 1. Prerequisites & Pairing

- **OS:** Linux (desktop, laptop, home server, Raspberry Pi)
- **Runtime:** Node.js **22+ LTS**
- **User account:** Run as a regular, non-root Linux user (`molecular-node` refuses to run as `root` unless explicitly overridden).

### Pair your node

```bash
# Pair interactively (prints QR code, clickable link, and 6-digit PIN)
molecular-node pair --url https://app.molpub.online

# Recommended for laptops/shared machines: encrypt keystore.json at rest
molecular-node pair --url https://app.molpub.online \
  --passphrase-file ~/.config/molecular-node/passphrase.txt \
  --encrypt-keystore
```

Open the printed link (or go to **Settings → Security → Pair New Device** in the web app) and enter the 6-digit PIN to authorize the node.

### Manage & Start

```bash
# Interactive Terminal UI (quotas, folder modes, snapshots, Groups)
molecular-node ui

# Start the background P2P sync & seeding daemon
molecular-node start
```

You can also view live Companion Node presence, health warnings, and storage usage in the web app under **Settings**.

---

## 2. Folder Sync Modes & Safe Usage

By default, mapped folders live under `~/Molecular/` (override with `MOLECULAR_NODE_SYNC_DIR`) and node state/blobs live under `~/.local/share/molecular-node/` (override with `MOLECULAR_NODE_DATA_DIR`).

| Mode | Behavior | Best For |
|---|---|---|
| **`protected`** *(Default)* | Files are materialized as read-only (`0444`) CoW reflinks or hardlinks. Local deletes stop local seeding **without** deleting from the Space. Use `unlock` / `lock` to edit. | Most users & shared Group Spaces |
| **`receive-only`** | Mirrors remote Space files locally; ignores local additions and deletions. Automatically enforced for read-only Group UCANs. | Backups & read-only mirrors |
| **`two-way`** | Full bidirectional sync. **Local deletions immediately delete the file from the Space (and all Group peers)** and `0444` protection is disabled. | Dedicated personal sync folders where you explicitly want local deletes to propagate |

### Editing Protected Files (`unlock` / `lock`)

Never manually `chmod +w` a `0444` file in a `protected` folder—on filesystems without CoW reflinks, editing a hardlinked file in place can corrupt the shared content-addressed blob. Always use the advisory checkout workflow:

```bash
# 1. Acquire an advisory lock and make the file writable (0644)
molecular-node unlock reports/q4-budget.xlsx

# 2. Edit and save in your OS app (daemon auto-commits after save, or run lock manually)
molecular-node lock reports/q4-budget.xlsx
```

### Safe Usage Checklist

- **Never point `molecular-node` at an existing Dropbox, Syncthing, Nextcloud, or MEGA folder.** Running two sync engines on the same directory causes conflict storms and delete loops.
- **Never run as `root`.** File ownership and `0444`/`0600` permissions can break or expose sensitive keys.
- **Confirm `two-way` deliberately.** Switching a folder to `two-way` requires `--yes` in the CLI (or explicit `[y/N]` confirmation in `molecular-node ui`).

---

## 3. Data Loss Risks & Recovery

Understanding where data loss can still happen helps you avoid it:

1. **`two-way` delete propagation:** Deleting a file locally in `two-way` mode deletes it from the Space for everyone. Use `protected` or `receive-only` unless you specifically want two-way deletions.
2. **Docs Sync (`DocsSyncEngine`) is Last-Write-Wins (LWW):**
   - Docs sync only touches `.md`, `.markdown`, and `.txt` files.
   - **Do not edit the same document simultaneously** in a local OS editor (Obsidian, VS Code) and in the browser—the last save wins.
   - As a safety net, before overwriting a modified local `.md` file with a remote update, `molecular-node` saves up to 5 rotating backups under `.molecular-doc-backups/`.
3. **Quota-driven snapshot pruning:**
   - Automatic deduplicated snapshots (`1h` / `1d` / `1w`) protect against accidental edits or deletions—and **remote peers cannot delete your local snapshots**.
   - However, if total blob usage exceeds your configured folder quota (`config set-quota`), the daemon prunes the **oldest snapshots first** to stay within quota. Watch for quota or low-disk warnings in the daemon logs and Web **Settings**.
4. **Single-node risk:** If a file was only ever on one offline node and you `rm -rf` both your working folder and `~/.local/share/molecular-node`, it cannot be recovered.

### Restoring & Verifying Data

```bash
# List retained local snapshots
molecular-node snapshots list

# Restore missing files from a snapshot (add --overwrite to replace modified files)
molecular-node snapshots restore <snapshotId>

# Verify SHA-256 integrity of all local blobs and quarantine any corrupted files
molecular-node verify
```

---

## 4. Group Spaces

```bash
# Print your Member Card to share with a Group Steward
molecular-node groups card

# Join a Group Space via invite link or code
molecular-node groups join "<inviteUrlOrCode>" --note "Always-on node"

# List joined Groups or stop syncing a Group (leaves local files intact)
molecular-node groups list
molecular-node groups remove <spaceDid>
```

---

## 5. Security, Privacy & Zero-Day Hardening

### Keystore Encryption at Rest

By default, `keystore.json` is saved with `0600` permissions (readable only by your Linux user). On laptops or shared hosts, encrypt it at rest with `scrypt` + `AES-256-GCM`:

```bash
# Encrypt an existing keystore.json
molecular-node keystore encrypt --passphrase-file ~/.config/molecular-node/passphrase.txt

# Run commands with an encrypted keystore (or set MOLECULAR_NODE_PASSPHRASE)
molecular-node --passphrase-file ~/.config/molecular-node/passphrase.txt start
```

### WebRTC IP Visibility & `--no-webrtc`

- When WebRTC is enabled (default), direct P2P transfers exchange ICE candidates—meaning **Group members you connect to can see your node's local/public IP address**.
- If you only want metadata/record sync over TLS WebSocket to your helper server (or want to eliminate the peer-to-peer WebRTC parser surface), start the daemon with:

```bash
molecular-node start --no-webrtc
```

### Sandboxing (`systemd` & Node `--permission`)

Because `molecular-node` parses peer data and holds Space keys in memory while running, isolate it with least privilege:

1. **Dedicated non-root user + `systemd` sandboxing:** Use the hardened unit template in `src/apps/node/deploy/molecular-node.service.example`, which enforces:
   - `ProtectSystem=strict`, `ProtectHome=tmpfs`, and `ReadWritePaths=` scoped **only** to `dataDir` and `syncRootDir`
   - `CapabilityBoundingSet=`, `NoNewPrivileges=true`, `RestrictNamespaces=true`, `SystemCallFilter=@system-service`
   - `MemoryMax=512M` to bound DoS/OOM impact
   - `LoadCredential=molecular-passphrase:...` for unattended encrypted keystores
2. **In-process Node 22+ `--permission` sandbox:** You can add an extra V8-level filesystem boundary:
   ```bash
   node --permission \
     --allow-fs-read="$HOME/.local/share/molecular-node" \
     --allow-fs-write="$HOME/.local/share/molecular-node" \
     --allow-fs-read="$HOME/Molecular" \
     --allow-fs-write="$HOME/Molecular" \
     $(which molecular-node) start
   ```
3. **Compartmentalize untrusted Groups:** Use `--data-dir` to run separate isolated node instances for untrusted public Groups vs. your private Habitat.
4. **Incident response:** If a device is lost or compromised, immediately **revoke its `device_did`** in the Web UI under **Settings → Security** (which rotates the Space epoch key).
