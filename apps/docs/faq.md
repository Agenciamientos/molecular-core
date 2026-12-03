# Troubleshooting & FAQ

## P2P Files

### Why does a file show as *Offline*?
Private P2P Files are stored on members' **Browser P2P Disks**, not on a central cloud server. A file shows as *Offline* when none of the peers who currently hold a copy have the Space open in their browser. As soon as anyone who has the file opens the Space, the status switches to **Online** and you can fetch it.

### Why are there two steps: *Fetch* and *Save to Device*?
- **Fetch** transfers the encrypted file peer-to-peer into your Browser P2P Disk, verifies its integrity, and lets your browser help seed it to the rest of the group.
- **Save to Device** exports a regular copy into your phone or computer's Downloads folder.

### How do I free up browser storage from P2P Files?
Open the **P2P Files** panel and click **Clear from P2P Disk** on large files you no longer need to seed. This frees local browser storage without deleting the file entry for other peers who still have it.

---

## Account, Devices & Recovery

### What happens if I clear my browser data or lose my phone?
- **If you have another paired device:** Open Molecular on your new phone/browser and pair it from **Settings → Security → Pair Device** on your existing device. You can also revoke the lost phone there.
- **If you enabled Email + PIN recovery:** Sign in on a fresh browser using your email and recovery PIN to restore your workspace.
- **If you chose 24-word self-custody:** Enter your 24-word recovery phrase on the onboarding recovery screen.

### Why does Molecular ask for my PIN or Passkey when I reload?
You enabled **Local Session Lock** in **Settings → Security**. This protects your workspace on shared devices and works 100% offline. You can change or turn it off anytime in **Settings → Security**.

---

## Storefront, Bookings & Quotas

### Do my clients need a Molecular account to book or chat with me?
No. Visitors can view your storefront, submit an encrypted booking/contact request, and even join a **Live Chat** right inside their browser (including WhatsApp and Instagram in-app browsers) without signing up.

### I'm getting close to my storage quota — how do I free space?
1. For synced records (bookings/messages): open **Inbox → Export & Clear**, download a CSV/JSON archive of old completed/declined records, and confirm deletion. This reclaims physical space on the sync server.
2. For public storefront images: remove unused photos from **Storefront**.

### I'm not receiving booking notifications
Check **Settings** to confirm **Web Push Notifications** are enabled and allowed by your browser/OS. On iOS, you must first add `app.molpub.online` to your **Home Screen** ("Share → Add to Home Screen") before Safari allows Web Push notifications.

---

## Live Chat & Connectivity

### Can I disable direct peer-to-peer (WebRTC) connections?
Yes. In **Settings**, you can opt out of direct WebRTC P2P transport if you prefer not to expose direct peer connections on a restricted network. Sync and text chat will continue working over the encrypted relay (note: P2P file transfers require WebRTC).
