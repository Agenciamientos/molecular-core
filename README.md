# Molecular

Local-first, end-to-end encrypted P2P protocol, Willow-backed Space SDK, companion sync node, and removable blind-seeding relay server.

Molecular is designed as an **open foundation for sovereign, multi-use-case local-first applications**—supporting encrypted shared Spaces, capability-based permissions (UCAN), asynchronous HPKE Drop-Box messaging, collaborative docs, P2P file sync, and optional Web2 helper relays that can be swapped out or self-hosted at any time.

---

## Packages & Applications

### Libraries (`LGPL-3.0-or-later`)
| Workspace | Description |
| :--- | :--- |
| [`packages/protocol`](packages/protocol) | Framework- and engine-agnostic P2P primitives: Ed25519/X25519 DIDs, Personas, Spaces, UCAN capabilities, HPKE Drop-Box envelopes, handle lease proofs, and storefront/site schemas. |
| [`packages/core`](packages/core) | Local-first client engine (`WillowSpaceStore`, `SpaceClient`, IndexedDB and Node storage drivers). |
| [`packages/shims`](packages/shims) | Removable Web2 helper adapters (WebSocket blind-seeding relay, WebRTC P2P transport, device pairing, custodial/sovereign identity, Drop-Box HTTP client, media broker, app delegation). |
| [`packages/i18n`](packages/i18n) | Zero-dependency, type-safe internationalization engine and locale catalogs (EN/ES). |
| [`packages/app-inbox`](packages/app-inbox) | Encrypted asynchronous mail & inbox app primitive (HPKE Drop-Box + private threads). |
| [`packages/app-feed`](packages/app-feed) | Group chat and public announcement feed app primitive. |
| [`packages/app-files`](packages/app-files) | Permissioned P2P file repository (Willow index + OPFS/filesystem storage + WebRTC chunked transfer). |
| [`packages/app-docs`](packages/app-docs) | Collaborative Yjs-backed Docs & Wiki synced over encrypted Willow snapshots. |
| [`packages/app-appointments`](packages/app-appointments) | Encrypted booking calendar, services, and contact inbox primitive. |
| [`apps/starter-app`](apps/starter-app) | Minimal browser reference app demonstrating third-party UCAN app delegation. |

### Infrastructure & Tools (`AGPL-3.0-or-later`)
| Workspace | Description |
| :--- | :--- |
| [`apps/server`](apps/server) | Single-VPS removable helper server (Fastify v5, `node:sqlite`, Willow blind seeder/WS relay, Spaces, Auth, Device Pairing, HPKE Drop-Box + VAPID push, media broker, encrypted backups, and public JSON discovery endpoints). Exposes a `MolecularServerPlugin` interface for external extensions. |
| [`apps/node`](apps/node) | Companion Linux CLI/TUI P2P storage & sync daemon (Node 22+, Willow persistence, protected filesystem sync, and WebRTC DataChannel seeding). |
| [`apps/docs`](apps/docs) | VitePress documentation site (EN/ES). |

---

## Core Design Principles

- **Local-First & End-to-End Encrypted:** Client devices own their cryptographic keys and sync encrypted Willow archives; relays act as blind seeders without read access to private Space data.
- **Removable Helper Shims:** WebSocket relays, media brokers, and custodial recovery shims sit behind clean interfaces so apps can operate peer-to-peer or migrate between self-hosted relays.
- **Capability-Based Permissions:** Fine-grained, path-scoped UCAN delegations enable multi-device sync, companion nodes, guest conversations, and third-party apps without sharing master keys.
- **Extensible Server Boundary:** `apps/server` exposes protocol-level JSON discovery endpoints (`/.well-known/molecular-registry.json`, `/.well-known/handle-proof.json`, `/site.json`) and a `MolecularServerPlugin` hook so custom web renderers or control planes can attach cleanly without forking the core server.

---

## Quick Start

### Prerequisites
- **Node.js `>= 22.0.0`** (uses built-in `node:sqlite`)

### Install, Build & Test
```bash
npm install
npm run build
npm run typecheck
npm test
```

### Run Components Locally
```bash
# Start the foundation helper/relay server
npm run start -w @molecular/server

# Run the browser starter app (Vite dev server on port 5174)
npm run dev -w @molecular/starter-app

# Run the documentation site (VitePress on port 5175)
npm run docs:dev
```

---

## Extending `@molecular/server`

`@molecular/server` accepts optional plugins implementing `MolecularServerPlugin`:

```ts
import { createMolecularServer, loadServerConfigFromEnv, type MolecularServerPlugin } from '@molecular/server';

const myPlugin: MolecularServerPlugin = {
  name: 'my-extension',
  async register(ctx) {
    ctx.app.get('/custom-status', async () => ({ ok: true }));
    return {
      async start() { /* optional startup hook */ },
      async close() { /* optional shutdown hook */ },
    };
  },
};

const server = await createMolecularServer({
  config: loadServerConfigFromEnv(),
  plugins: [myPlugin],
});

await server.start();
```

---

## Licensing

Copyright (C) 2026 Agenciamientos SA `<contact@agenciamientos.org>`

- **`apps/server`, `apps/node`, `apps/docs`:** Licensed under [`AGPL-3.0-or-later`](https://www.gnu.org/licenses/agpl-3.0.txt).
- **`packages/*`, `apps/starter-app`:** Licensed under [`LGPL-3.0-or-later`](https://www.gnu.org/licenses/lgpl-3.0.txt).

See [LICENSE](LICENSE) for full details.
