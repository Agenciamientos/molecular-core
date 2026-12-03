# Feed, Live Chats & Apps

Beyond your Storefront, Docs, and P2P Files, Molecular includes communication tools and modular apps that you can enable per Space.

## Posts, Private Notes & Group Discussion {#feed-group-discussion}

### Public Posts & Formatting {#public-posts-formatting}

Open **Posts & Private Notes** (`/feed`) in your personal Homestead to publish updates, announcements, or articles to your public storefront and `/posts` blog.

- **Safe Markdown formatting:** Posts support `**bold**`, `*italic*`, headings (`#`, `##`), bullet lists, blockquotes (`>`), and `https://` links. Use the composer toolbar or toggle **Preview** before publishing.
- **Photos (up to 4 per post):** Attached photos are automatically validated, stripped of private camera/GPS EXIF metadata, and re-encoded to lightweight WebP before publishing. You can reorder photos and add captions/alt text.
- **Tags & Top-Menu Collections:** Add comma-separated tags for filtering, or assign a post to a **Top-Menu Collection** (configured in **Storefront → Top Menu**) to route articles into custom menu tabs on your public page.
- **Replies & edits:** You can edit published posts or add replies directly from the stream.

### Private Notes {#private-notes}

Switch to the **Private Notes** tab in `/feed` for personal scratchpads, prep checklists, or reminders:

- **End-to-end encrypted:** Stored encrypted with your Space key (`/apps/feed-private`) and visible only to you across your paired devices.
- **Safe Markdown supported:** Same clean formatting as public posts.
- **No public photo uploads:** Public image uploads are intentionally disabled in Private Notes so private notes can never accidentally leak unencrypted images.

### Group Discussion {#group-discussion}

Every Group Space includes a private, end-to-end encrypted discussion stream for authorized group members.

## Storefront Guest Live Chat

When a visitor submits an inquiry or booking through your public Storefront, you don't have to move the conversation to email or WhatsApp:

1. Open **Inbox** and click **Start Live Chat** on the visitor's request.
2. Molecular creates a dedicated, isolated encrypted **Conversation Space** just for you and that visitor.
3. The visitor can chat with you live in their browser—**still without needing an account**.
4. If the visitor wants to keep the chat history across devices, they can upgrade to a full Molecular identity in one click.

You can manage all active conversations from the **Chats** tab (`/chats`).

## Modular App Catalog (`/apps`)

Open **Apps** from the navigation bar to see available built-in and external apps:

### Habits & Tasks (Personal Homestead)
A private, end-to-end encrypted personal tracker with:
- **Daily Check-in** with reusable custom personal fields.
- **Daily Habits** table with streaks and a 14-day heatmap.
- **Kanban Task Board** with custom columns, collapsed `Done` column, and task descriptions/custom fields.
- **Date-grouped Logs** recording check-ins, completed habits, and task status changes.

### Group Chess (Group Spaces)
Enable **Group Chess** in any Group Space to play live matches with group members, complete with instant moves, two-step draw offers, end-of-game notifications, **Game Review** replay controls, and knockout **Group Tournament** brackets.

### External Ecosystem Apps
Third-party or custom apps hosted on their own subdomains can connect to your Molecular identity via the `/authorize` consent screen. You stay in control of which Space and permissions they receive, and can revoke access anytime in **Settings → Security**.

::: details Under the hood (Technical details)
- **Isolated Conversation Spaces:** Each storefront live chat spawns its own `chat_space_did`. The visitor generates an ephemeral `guest_did` + `replyToken` on the storefront; when you accept, your browser seals a scoped guest capability into a blind HPKE invite handoff.
- **Direct P2P upgrade:** Live chats use `EphemeralChannel` for typing indicators, presence, and WebRTC SDP/ICE signaling, upgrading automatically to direct WebRTC DataChannels (which you can opt out of in **Settings**).
- **Lazy-loaded modular apps:** Apps like Habits & Tasks (`/apps/habits/*`) and Group Chess (`/apps/chess/*`) are code-split async bundles that load only when opened, keeping initial PWA load fast.
:::
