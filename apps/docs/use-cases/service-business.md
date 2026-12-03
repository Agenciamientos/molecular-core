# Use Case: Solo Service Business

Ideal for independent therapists, tutors, coaches, craftspeople, consultants, repair technicians, and small local studios who want a fast booking page without paying platform commissions or exposing client messages to third-party trackers.

## Recommended setup

1. **Configure your Storefront ([Guide](/guide/storefront-and-bookings)):**
   - Add your service menu with clear durations and prices.
   - Set your weekly availability hours.
   - Upload a few photos of your work or studio (automatically optimized for mobile WebViews).
   - Pick your storefront language (`en` or `es`) and share your link in your Instagram bio, WhatsApp status, or business card QR code.
2. **Turn on Web Push Notifications** in **Settings** so you know the moment a client submits a request.
3. **Keep client conversations private:**
   - Review incoming requests in **Inbox** and approve/decline slots (busy times update automatically on your public page).
   - For follow-up questions before an appointment, click **Start Live Chat** to talk directly with the client in an encrypted room—no app install or sign-up required for them.
4. **Stay tidy once a month:**
   - Use **Inbox → Export & Clear** to download a CSV/JSON backup of completed bookings and free up sync storage.
5. **Use your Homestead workspace for yourself:**
   - Keep private client prep notes in personal **Docs** (`/docs`) and track daily routines or business tasks in **Habits & Tasks**.

::: details Under the hood (Why this works well for independent practitioners)
- **Works inside WhatsApp & Instagram in-app browsers:** The public storefront ships zero third-party CDNs or heavy frameworks and uses a standalone WebView-safe HPKE booking script.
- **Privacy by default:** Even the server hosting your storefront cannot read what clients write in their booking notes or live chats.
- **Portable business records:** Your service catalog, bookings, and notes belong to your Space—you can export them anytime without vendor lock-in.
:::
