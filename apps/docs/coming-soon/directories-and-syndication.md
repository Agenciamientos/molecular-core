# Coming Soon: Directories, RSS & Fediverse Syndication

> **Status:** Planned (Stage 13) — not yet released.

Public storefronts shouldn't have to rely on closed social media algorithms to be discovered. Molecular is planning open, curator-owned discovery and syndication tools.

## What it will unlock

- **Built-in RSS & JSON Feeds:** Every public storefront with public Feed posts will automatically expose `/feed.xml` (RSS/Atom) and `/feed.json` so anyone can follow your updates in any standard feed reader.
- **Followable on the Fediverse (Mastodon & ActivityPub):** Opt-in ActivityPub broadcast so followers on Mastodon and other Fediverse platforms can follow your storefront updates directly.
- **Curator-Owned Local Directories:** Community organizers, guilds, or local networks will be able to run their own **Curator Directory Space**—approving member storefronts, organizing them by category/region, and publishing a searchable web directory.
- **Built-in Subscriptions Reader:** A clean **Subscriptions** tab inside Molecular to follow RSS/Atom feeds, JSON Feeds, and Fediverse accounts, with portable OPML export.

::: details Under the hood (Planned architecture)
- Optional directory metadata (`categories`, `region`, `tags`, `directoryOptIn`) in `site.json`.
- Curator Directory Spaces backed by a derived SQLite FTS5 read-indexer for fast category/region search and aggregated feeds.
- Optional ActivityPub Broadcast & Relay shim (WebFinger + HTTP-Signature `Create`/`Update`/`Delete` and directory `Announce` boosts).
- Subscriptions list + OPML export stored in your synced Space; fetched feed items kept in bounded ephemeral local cache via an SSRF-hardened, removable Feed Fetcher Shim (bypassable when running a Companion Node).
:::
