import {
  bytesToUtf8,
  type CapabilityGrant,
  CapabilityGrantSchema,
  type CapabilityToken,
  CapabilityTokenSchema,
  fromBase64Url,
  isValidEd25519DidKey,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';
import { z } from 'zod';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export function isAllowedAppRedirectOrigin(urlStr: string): boolean {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol === 'https:') {
      return true;
    }
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' ||
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === '[::1]')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Only app-scoped capabilities may be requested by external subdomain/third-party apps.
 * Governance (`space/govern`), Drop-Box decryption (`dropbox/decrypt`), and wildcard (`*`)
 * are strictly disallowed in external app delegation requests.
 */
export const ExternalAppCapabilityGrantSchema = CapabilityGrantSchema.refine(
  (g) =>
    g.with.startsWith('app:') &&
    g.with !== 'app:*' &&
    (g.can === 'app/read' || g.can === 'app/write' || g.can === 'app/publish'),
  {
    message:
      'External apps may only request explicit app:<appId> read/write/publish capabilities.',
  },
);

export const AppAuthorizationRequestSchema = z
  .object({
    appName: z.string().trim().min(1).max(80),
    appOrigin: z.string().url().refine(isAllowedAppRedirectOrigin, {
      message: 'appOrigin must be an https:// origin (or localhost in development).',
    }),
    appDid: DidKeySchema,
    appX25519Pub: z.string().min(32).max(128),
    requestedCaps: z.array(ExternalAppCapabilityGrantSchema).min(1).max(16),
    redirectUri: z.string().url().refine(isAllowedAppRedirectOrigin, {
      message: 'redirectUri must be an https:// URL (or localhost in development).',
    }),
    state: z.string().min(8).max(128),
  })
  .refine(
    (req) => {
      try {
        return new URL(req.redirectUri).origin === new URL(req.appOrigin).origin;
      } catch {
        return false;
      }
    },
    {
      message: 'redirectUri must match appOrigin.',
      path: ['redirectUri'],
    },
  );

export type AppAuthorizationRequest = z.infer<typeof AppAuthorizationRequestSchema>;

export const AppAuthorizationGrantSchema = z.object({
  version: z.literal(1),
  spaceDid: DidKeySchema,
  spaceLabel: z.string().trim().min(1).max(80).optional(),
  serverBaseUrl: z.string().url(),
  capability: CapabilityTokenSchema,
  epochId: z.number().int().min(1).optional(),
  state: z.string().min(8).max(128),
});

export type AppAuthorizationGrant = z.infer<typeof AppAuthorizationGrantSchema>;

export type ParsedVaultGrantFragment =
  | { ok: true; grant: AppAuthorizationGrant }
  | { ok: false; error: string; state?: string };

/**
 * Extracts unique appId names from app-scoped capability grants (e.g. `app:tasks` or `app:homework/did:...` -> `tasks`, `homework`).
 */
export function extractAppIdsFromCaps(caps: readonly CapabilityGrant[]): string[] {
  const ids = new Set<string>();
  for (const grant of caps) {
    if (!grant.with.startsWith('app:')) continue;
    const rest = grant.with.slice('app:'.length);
    const appId = rest.split('/')[0]?.trim();
    if (appId && appId !== '*') {
      ids.add(appId);
    }
  }
  return Array.from(ids);
}

/**
 * Builds the Vault `/authorize` URL that an external app redirects to for user consent.
 */
export function buildVaultAuthorizeUrl(
  vaultBaseUrl: string,
  request: AppAuthorizationRequest,
): string {
  const validated = AppAuthorizationRequestSchema.parse(request);
  const url = new URL('/authorize', vaultBaseUrl);
  url.searchParams.set('app_name', validated.appName);
  url.searchParams.set('app_origin', new URL(validated.appOrigin).origin);
  url.searchParams.set('app_did', validated.appDid);
  url.searchParams.set('app_x25519_pub', validated.appX25519Pub);
  url.searchParams.set(
    'caps',
    toBase64Url(utf8ToBytes(JSON.stringify(validated.requestedCaps))),
  );
  url.searchParams.set('redirect_uri', validated.redirectUri);
  url.searchParams.set('state', validated.state);
  return url.toString();
}

/**
 * Parses and validates incoming query parameters on the Vault `/authorize` page.
 */
export function parseVaultAuthorizeParams(
  input: URLSearchParams | string,
): AppAuthorizationRequest {
  const params = typeof input === 'string' ? new URLSearchParams(input) : input;
  const rawCaps = params.get('caps') ?? '';
  let parsedCaps: unknown = [];
  if (rawCaps) {
    try {
      parsedCaps = JSON.parse(bytesToUtf8(fromBase64Url(rawCaps)));
    } catch {
      throw new Error('Malformed caps parameter.');
    }
  }

  return AppAuthorizationRequestSchema.parse({
    appName: params.get('app_name') ?? '',
    appOrigin: params.get('app_origin') ?? '',
    appDid: params.get('app_did') ?? '',
    appX25519Pub: params.get('app_x25519_pub') ?? '',
    requestedCaps: parsedCaps,
    redirectUri: params.get('redirect_uri') ?? '',
    state: params.get('state') ?? '',
  });
}

/**
 * Encodes an approved UCAN authorization grant into a URL `#fragment` string
 * so it is never transmitted to HTTP servers in logs or Referer headers.
 */
export function encodeVaultGrantFragment(grant: AppAuthorizationGrant): string {
  const validated = AppAuthorizationGrantSchema.parse(grant);
  const encoded = toBase64Url(utf8ToBytes(JSON.stringify(validated)));
  return `mol_grant=${encoded}`;
}

export function encodeVaultErrorFragment(error: string, state: string): string {
  const params = new URLSearchParams();
  params.set('mol_error', error);
  params.set('state', state);
  return params.toString();
}

/**
 * Parses the `#fragment` returned by the Vault `/authorize` consent screen.
 * Returns `null` if the hash does not contain a Molecular Vault response.
 */
export function parseVaultGrantFragment(hash: string): ParsedVaultGrantFragment | null {
  const clean = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!clean) {
    return null;
  }
  const params = new URLSearchParams(clean);
  const err = params.get('mol_error');
  if (err) {
    const state = params.get('state') ?? undefined;
    return { ok: false, error: err, ...(state ? { state } : {}) };
  }
  const encoded = params.get('mol_grant');
  if (!encoded) {
    return null;
  }
  try {
    const json = JSON.parse(bytesToUtf8(fromBase64Url(encoded))) as unknown;
    const grant = AppAuthorizationGrantSchema.parse(json);
    return { ok: true, grant };
  } catch (parseErr) {
    return {
      ok: false,
      error: parseErr instanceof Error ? parseErr.message : 'Invalid authorization grant.',
    };
  }
}

export type { CapabilityToken };
