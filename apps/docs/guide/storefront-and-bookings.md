# Storefront & Bookings

Your Homestead includes a public web page (**Storefront**) paired with an end-to-end encrypted **Appointments & Contact Inbox**.

## Setting up your public Storefront

Open **Storefront** in the app to edit what visitors see:

- **Profile & Branding:** Business or personal name, bio, theme, and language (`en` / `es`).
- **Services & Offerings:** Add items with title, description, duration, and price notes.
- **Weekly Hours:** Set your available days and time windows. When you approve a booking, Molecular automatically updates your public busy slots so visitors don't double-book you.
- **Photos:** Upload images for your profile or services. Images are automatically resized to WebP and stripped of camera/GPS EXIF metadata before publishing.
- **Share your page:** Use the **Share** button to copy your public URL or show a QR code.

## Receiving encrypted bookings & messages

When a visitor opens your public page (even inside WhatsApp or Instagram's in-app browser):

1. They pick a service/time or fill out the contact form—**no account or login required**.
2. Their browser encrypts the message directly to your Space and submits it.
3. If you enabled notifications in **Settings**, you receive a privacy-preserving push alert (the alert contains no message content—just a wake signal to open your Inbox).

### Contact Card & Direct Encrypted Messages {#contact-card-direct-messages}

In addition to public storefront submissions, you can exchange direct end-to-end encrypted messages with other Molecular users using your **Contact Card**:

- **Share your Contact Card:** Copy it from **Inbox → Messages → Copy My Card** or from **Storefront → Share → Advanced Contact Card**.
- **Send a direct message:** Paste someone else's Contact Card in **Inbox → Messages** to send them an encrypted asynchronous message without needing them to have a public storefront enabled.
- **Safe to share publicly:** Your Contact Card only contains your Space's public encryption address—never your private keys or recovery phrase.

## Managing your Inbox

Open **Inbox** to review incoming requests:

- **Approve, Decline, or Complete** booking requests. Approved appointments automatically mark those time slots busy on your storefront.
- **Start Live Chat:** Click **Start Live Chat** on any booking or inquiry to open a private, real-time encrypted chat room with that visitor. See [Feed, Live Chats & Apps](/guide/feed-chats-and-apps#storefront-guest-live-chat).

## Exporting & clearing old records (Quota management)

To keep your workspace fast and within your storage quota:

1. Open **Inbox** and click **Export & Clear**.
2. Choose a date range (for example, completed or declined bookings older than 30 days).
3. Download a local **CSV or JSON** archive for your records.
4. Confirm deletion—Molecular prunes those records locally and reclaims physical disk space on the sync server.

::: details Under the hood (Technical details)
- **Schema-validated `site.json`:** Public storefronts render exclusively from a Zod-validated `site.json` document using audited server-side templates with Schema.org JSON-LD and strict CSP. No arbitrary user HTML/JS runs on free-tier storefronts.
- **Space-bound HPKE Drop-Box:** Visitor submissions are encrypted in the browser with RFC 9180 HPKE to a keypair derived from the **Space** (never your root identity), protected by IP rate limiting and stateless SHA-256 Proof-of-Work (`POST /api/dropbox`).
- **Media pipeline:** Public uploads are validated with `sharp`, stripped of EXIF metadata, re-encoded to WebP, and accounted atomically against your S3/object storage quota.
- **Physical reclamation:** Export & Clear triggers Willow prefix pruning + server-side compaction so deleted bookings actually reduce your metered NVMe usage.
:::
