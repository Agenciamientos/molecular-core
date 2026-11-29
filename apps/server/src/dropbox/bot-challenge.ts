import { type BotChallengePayload, verifyPowChallenge } from '@molecular/shims';

import type { BotChallengeConfig } from '../config.js';

export interface BotChallengeVerificationInput {
  spaceDid: string;
  remoteIp: string;
  challenge?: BotChallengePayload;
}

export interface BotChallengeVerifier {
  verify(input: BotChallengeVerificationInput): Promise<{ ok: boolean; reason?: string }>;
}

/**
 * Pluggable Drop-Box bot challenge verifier supporting:
 * - Cloudflare Turnstile (production managed mode)
 * - Stateless SHA-256 Proof-of-Work (WebView-safe, zero third-party dependency)
 * - No-op mode (local testing)
 */
export function createBotChallengeVerifier(
  config: BotChallengeConfig,
  fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis),
): BotChallengeVerifier {
  if (config.mode === 'none') {
    return {
      async verify() {
        return { ok: true };
      },
    };
  }

  if (config.mode === 'pow') {
    return {
      async verify({ spaceDid, challenge }) {
        if (!challenge || challenge.kind !== 'pow') {
          return { ok: false, reason: 'Proof-of-Work bot challenge required.' };
        }
        const valid = await verifyPowChallenge({
          spaceDid,
          solution: challenge,
          minDifficulty: config.powDifficulty,
        });
        return valid
          ? { ok: true }
          : { ok: false, reason: 'Proof-of-Work solution is invalid or expired.' };
      },
    };
  }

  // Turnstile mode
  return {
    async verify({ remoteIp, challenge }) {
      if (!config.turnstileSecretKey) {
        return { ok: false, reason: 'Turnstile secret key not configured on server.' };
      }
      if (!challenge || challenge.kind !== 'turnstile') {
        return { ok: false, reason: 'Turnstile verification token required.' };
      }

      const body = new URLSearchParams({
        secret: config.turnstileSecretKey,
        response: challenge.token,
        remoteip: remoteIp,
      });

      const res = await fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });

      if (!res.ok) {
        return { ok: false, reason: `Turnstile upstream returned HTTP ${res.status}.` };
      }

      const data = (await res.json()) as { success?: boolean };
      return data.success ? { ok: true } : { ok: false, reason: 'Turnstile verification failed.' };
    },
  };
}
