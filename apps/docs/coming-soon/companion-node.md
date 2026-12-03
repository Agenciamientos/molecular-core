# Coming Soon: Companion Sync Node

> **Status:** Planned (Stage 12) — not yet released.

Today, P2P Files live inside your browser's **Browser P2P Disk**, which means files are only seeded while a browser tab is open and within browser storage limits.

The **Companion Sync Node** is an optional lightweight desktop/CLI daemon you can run on a home computer, laptop, or small server (like a Raspberry Pi) to supercharge your Spaces.

## What it will unlock

- **Always-on P2P seeding:** Keep your Homestead and Group Space files available 24/7, even when your phone and browser tabs are closed.
- **Large local folders (100 GB+):** Map any Space directly to a regular folder on your computer with configurable disk quotas.
- **Flexible sync modes per folder:**
  - *Full two-way sync* (like a private, sovereign Syncthing/Dropbox across your own devices and Spaces)
  - *Receive-only / Backup* (automatically archive Space files onto your home drive)
  - *Send-only* (publish files from a local folder into a Space)
- **Automatic snapshots:** Hourly, daily, and weekly deduplicated local snapshots so you can restore accidentally changed or deleted files.
- **Optional Markdown Docs folder sync:** Edit plain `.md` files in your favorite desktop editor (Obsidian, VS Code, etc.) and sync them with Molecular Docs.

::: details Under the hood (Planned architecture)
- Standalone Node 22+ companion daemon paired via `device_did` and scoped UCAN capabilities.
- Speaks the same `P2pFileTransport` protocol as the browser over Node WebRTC (`werift` / `node-datachannel`) with streaming `node:crypto` SHA-256 verification.
- Uses content-addressed deduplicated `sha256` blobs for snapshots (`1h`, `1d`, `1w`) with quota-aware pruning.
- The web app will display online companion-node availability right alongside Browser P2P Disk status.
:::
