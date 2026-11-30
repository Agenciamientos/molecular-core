import crypto from 'node:crypto';

import { sha256Hex } from '../auth/crypto.js';

/** Unambiguous uppercase alphanumeric alphabet (excludes 0/O, 1/I/L). */
const VOUCHER_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/**
 * Generates a single-use human-readable activation code (`MOL-XXXX-XXXX-XXXX`, ~59 bits entropy).
 */
export function generateVoucherCode(): { code: string; codeHash: string; codePrefix: string } {
  const groups: string[] = [];
  for (let g = 0; g < 3; g++) {
    let part = '';
    for (let i = 0; i < 4; i++) {
      part += VOUCHER_ALPHABET[crypto.randomInt(0, VOUCHER_ALPHABET.length)]!;
    }
    groups.push(part);
  }
  const code = `MOL-${groups.join('-')}`;
  return {
    code,
    codeHash: sha256Hex(code),
    codePrefix: `MOL-${groups[0]}-...`,
  };
}

/**
 * Normalizes user-entered voucher codes (case-insensitive, tolerates missing/extra hyphens or spaces)
 * into canonical `MOL-XXXX-XXXX-XXXX` before SHA-256 hashing.
 */
export function normalizeVoucherCode(raw: string): string | null {
  const cleaned = raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!cleaned.startsWith('MOL') || cleaned.length !== 15) {
    return null;
  }
  const body = cleaned.slice(3);
  if (!/^[A-Z0-9]{12}$/.test(body)) {
    return null;
  }
  return `MOL-${body.slice(0, 4)}-${body.slice(4, 8)}-${body.slice(8, 12)}`;
}

export function hashVoucherCode(raw: string): string | null {
  const normalized = normalizeVoucherCode(raw);
  return normalized ? sha256Hex(normalized) : null;
}
