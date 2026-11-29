import { sha256, utf8ToBytes } from '@molecular/protocol';

/**
 * Counts leading zero bits in a hash buffer.
 */
export function countLeadingZeroBits(bytes: Uint8Array): number {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    for (let shift = 7; shift >= 0; shift--) {
      if ((byte & (1 << shift)) === 0) {
        bits += 1;
      } else {
        return bits;
      }
    }
  }
  return bits;
}

export interface PowSolution {
  kind: 'pow';
  challenge: string;
  nonce: string;
  timestamp: number;
  difficulty: number;
}

function powInput(spaceDid: string, challenge: string, timestamp: number, nonce: string): Uint8Array {
  return utf8ToBytes(`molecular/pow/v1:${spaceDid}:${challenge}:${timestamp}:${nonce}`);
}

/**
 * Solves a lightweight stateless SHA-256 Proof-of-Work challenge for restricted WebViews
 * or self-hosted deployments without third-party CAPTCHA dependencies.
 */
export async function solvePowChallenge(options: {
  spaceDid: string;
  challenge: string;
  difficulty: number;
  timestamp?: number;
  maxIterations?: number;
}): Promise<PowSolution> {
  const timestamp = options.timestamp ?? Date.now();
  const maxIterations = options.maxIterations ?? 5_000_000;

  for (let i = 0; i < maxIterations; i++) {
    const nonce = i.toString(36);
    const digest = await sha256(powInput(options.spaceDid, options.challenge, timestamp, nonce));
    if (countLeadingZeroBits(digest) >= options.difficulty) {
      return {
        kind: 'pow',
        challenge: options.challenge,
        nonce,
        timestamp,
        difficulty: options.difficulty,
      };
    }
  }

  throw new Error(`Failed to solve PoW challenge within ${maxIterations} iterations.`);
}

/**
 * Verifies a SHA-256 Proof-of-Work solution against minimum difficulty and timestamp skew.
 */
export async function verifyPowChallenge(options: {
  spaceDid: string;
  solution: PowSolution;
  minDifficulty: number;
  maxAgeMs?: number;
  nowMs?: number;
}): Promise<boolean> {
  const nowMs = options.nowMs ?? Date.now();
  const maxAgeMs = options.maxAgeMs ?? 5 * 60 * 1000;

  if (options.solution.difficulty < options.minDifficulty) {
    return false;
  }
  if (Math.abs(nowMs - options.solution.timestamp) > maxAgeMs) {
    return false;
  }

  const digest = await sha256(
    powInput(
      options.spaceDid,
      options.solution.challenge,
      options.solution.timestamp,
      options.solution.nonce,
    ),
  );
  return countLeadingZeroBits(digest) >= options.minDifficulty;
}
