# What is Molecular?

Molecular is a **local-first workspace and publishing platform**. It combines three things you normally need separate tools for:

1. **A public storefront** — a fast, clean web page for your services, hours, photos, and public updates.
2. **A private personal homestead** — your encrypted inbox for client bookings and messages, plus personal docs, files, and habit/task tracking.
3. **Private group spaces** — shared rooms for a team, classroom, study group, or family with discussion, collaborative docs, peer-to-peer file sharing, and modular apps.

## How it is different from typical web apps

In most web platforms, your account, messages, and files live inside a company's database. If you leave or lose access, you lose your workspace.

In Molecular:

- **Your device holds your workspace first.** Pages load quickly and keep working even on flaky mobile connections.
- **Private data is encrypted end-to-end.** Bookings, private chats, group discussions, docs, and personal records are encrypted before leaving your device.
- **The server is a helper, not the owner.** It relays encrypted sync updates while your phone is asleep, serves your public storefront to web visitors, and forwards encrypted booking submissions.
- **No tracking or ad scripts.** Public storefronts are lightweight and work cleanly inside restricted mobile browsers (like WhatsApp or Instagram in-app browsers).

## Three core concepts

| Concept | What it means day-to-day |
|---|---|
| **Your Identity** | Who you are across your devices. You can sign in easily with email + PIN recovery, or manage your own 24-word recovery phrase directly. |
| **Your Homestead** | Your personal 1-person Space. It holds your public Storefront, your private Appointments/Inbox, your personal Docs, Files, Feed, and Habits & Tasks. |
| **Group Spaces** | Shared spaces you create or join (e.g., a classroom, team, or family group). Each Space has its own members, permissions, and enabled apps. |

::: details Under the hood (Technical details)
Molecular is built around a 4-layer hierarchy:

```text
Root Seed / Sovereign Identity
 └── Persona (unlinkable derived identity)
      └── Space (1-person homestead, live chat room, or multi-member group)
           ├── Roles & Capabilities (Steward / Member / Guest + per-app scopes)
           └── Installed Apps (Public Read, Public Drop-Box, or Private E2EE)
```

- **Zero server-side business logic:** There are no server SQL tables for appointments, chats, docs, or group permissions. Application state lives in portable, cryptographically verifiable local-first stores (`@earthstar/willow`).
- **Removable helper shims:** The VPS only provides transport/blind-seeding (`wss://`), optional encrypted key custody, public storefront HTML rendering from `site.json`, and an encrypted Drop-Box endpoint.
- **Strict origin isolation:** The owner app (`app.molpub.online`) is separated from public storefronts (`sites.molpub.online` / `*.sites.molpub.online` / custom domains).
:::

## Next steps

- Learn [How It Works](/start/how-it-works) in plain terms.
- Follow the [Quick Start](/start/quick-start) to set up your homestead in a few minutes.
- Browse [Use Cases](/use-cases/service-business) to see how others organize their spaces.
