# Coming Soon: P2P Group Audio & Screen Share

> **Status:** Planned (Stage 14) — not yet released.

Quick voice check-ins, study group office hours, and screen-sharing walkthroughs directly inside your Group Spaces—without jumping to an external meeting link.

## What it will unlock

- **One-click Group Audio Calls:** Join a live voice room right from any Group Space with mute/unmute, audio device selection, and active-speaker indicators.
- **Live Screen Sharing:** Share your screen (one active presenter at a time) for walkthroughs, code reviews, or classroom demos (view-only on mobile Safari).
- **Direct peer-to-peer privacy:** Audio and screen streams connect directly between participants' browsers for small groups (up to **10 participants**), requiring no central media server.

::: details Under the hood (Planned architecture)
- Headless `@molecular/app-call` controller using pure P2P WebRTC mesh over the existing `EphemeralChannel` signaling (`call.join`, `call.leave`, `call.mute`, `call.screen`, SDP/ICE), capped at 10 participants.
- Uses pre-allocated video transceivers for clean screen-share renegotiation.
- Ships STUN-only by default (with clear NAT/firewall notice if direct P2P fails) while keeping `VITE_MOLECULAR_ICE_SERVERS` configurable; a hosted TURN + E2EE SFU bridge (e.g., LiveKit/Jitsi) is reserved as a future paid-tier upgrade for larger rooms (>10 participants) and strict corporate firewalls.
:::
