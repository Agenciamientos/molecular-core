# Account, Devices & Security

Molecular protects your workspace using device-specific keys rather than storing your master secret in plain text. Here is how to manage recovery, pair devices, and lock your session day-to-day.

## Recovery options: Email + PIN vs. 24-Word Phrase

When creating an account, you choose between two recovery modes:

- **Custodial / Recovery Vault (Email + PIN):**
  - Best for everyday convenience and surviving lost phones or Safari browser storage clears.
  - Your recovery secret is wrapped with your PIN before leaving your browser and stored encrypted on the helper server.
  - You can upgrade to **Self-Custody** anytime in **Settings → Security** by saving your 24-word recovery phrase and revoking the server's recovery copy.
- **Self-Sovereign (24-Word Recovery Phrase):**
  - Nothing is stored on the server for recovery.
  - Write down your 24 words on paper or in a password manager. Anyone with those 24 words can recover your identity, and if you lose them with no other paired devices, nobody can reset them for you.

## Pairing and managing devices

Each browser you sign in on gets its own **Device Key**. You can view and revoke devices anytime in **Settings → Security → Active Devices**.

### Pair a new device
1. On an already signed-in device, open **Settings → Security** and start **Pair Device**.
2. Scan the QR code or enter the short pairing PIN on the new phone/laptop.
3. Confirm the pairing request. The new device receives its own device key and syncs your Spaces.

### Revoke a lost or stolen device
1. Open **Settings → Security → Active Devices** on another device.
2. Click **Revoke** next to the lost device.
3. Molecular removes its authorization and rotates Space encryption keys so it can no longer read new updates.

## Local Session Lock (PIN or Passkey)

If you share a computer or want an extra lock screen on your phone:

1. Go to **Settings → Security → Local Session Lock**.
2. Choose **Local PIN** or **Passkey (biometrics / hardware key)**.
3. Once enabled, you can lock your session manually at any time, and reloading the app will ask you to unlock locally—**100% offline**, without contacting any server.

## Connected external apps

Molecular can act as your identity vault for external ecosystem apps. When an external app asks for access, you will see a consent screen showing the exact Space and permissions requested. You can review or revoke any connected app in **Settings → Security → Connected Apps**.

::: details Under the hood (Technical details)
- **Non-extractable device keys:** Each browser generates an Ed25519/WebCrypto `device_did` and wrapping keypair stored locally. The raw 24-word BIP-39 mnemonic is **not** persisted in day-to-day IndexedDB storage.
- **Control Log (`/_meta/control`):** Authorized devices, members, and external apps (`kind: 'app'`) are recorded in each Space's signed Control Log. Revocation appends a revocation entry and triggers epoch key rotation (`key.rotate`).
- **Encrypted `RootManifest`:** Your list of personas and active Spaces is encrypted client-side and synced via optimistic versioned snapshots (`GET`/`PUT /api/v1/account/manifest`).
- **Local Session Lock:** Wraps the local device unlock key using either a PBKDF2-derived key (PIN) or WebAuthn PRF output (Passkey).
- **Scoped UCAN Delegation:** External apps receive path-scoped UCAN capabilities (`app:<appId>/read|write|publish`) enforced both client-side and by `/ws/sync`.
:::
