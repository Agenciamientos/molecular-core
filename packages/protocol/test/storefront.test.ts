import { describe, expect, it } from 'vitest';

import { generateEd25519KeyPair, generateX25519KeyPair } from '../src/identity/derivation.js';
import { SiteDocumentSchema, toSchemaOrgJsonLd } from '../src/storefront/site-schema.js';
import { toBase64Url } from '../src/utils/bytes.js';

describe('Spec 03 — Public Storefront Schema', () => {
  it('validates a structured site.json and emits Schema.org JSON-LD', () => {
    const space = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const site = SiteDocumentSchema.parse({
      version: 1,
      spaceDid: space.did,
      dropboxPubKey: toBase64Url(dropbox.publicKey),
      profile: {
        name: 'Clínica Dental Pérez',
        tagline: 'Odontología general y preventiva',
        locale: 'es-GT',
        timezone: 'America/Guatemala',
        logoUrl: 'https://cdn.example.net/space/logo.webp',
      },
      services: [
        {
          id: 'svc-checkup',
          name: 'Consulta General',
          description: 'Revisión completa y diagnóstico.',
          durationMinutes: 30,
          price: { amount: 25, currency: 'USD' },
        },
      ],
      openingHours: [{ dayOfWeek: ['Mon', 'Tue', 'Wed'], opens: '09:00', closes: '17:00' }],
      busySlots: [{ start: '2026-12-01T15:00:00.000Z', durationMinutes: 30 }],
      contactEnabled: true,
    });

    const jsonLd = toSchemaOrgJsonLd(site, 'https://clinic.example-sites.net');
    expect(jsonLd['@type']).toBe('LocalBusiness');
    expect(jsonLd.name).toBe('Clínica Dental Pérez');
  });

  it('rejects raw script tags and non-https URLs on free-tier storefronts', () => {
    const space = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const xssAttempt = SiteDocumentSchema.safeParse({
      version: 1,
      spaceDid: space.did,
      dropboxPubKey: toBase64Url(dropbox.publicKey),
      profile: {
        name: 'Clinic <script>alert(1)</script>',
        timezone: 'UTC',
        logoUrl: 'javascript:alert(1)',
      },
      services: [],
      openingHours: [],
    });

    expect(xssAttempt.success).toBe(false);

    // Loopback http://localhost is permitted for local dev, while remote http:// is rejected
    const loopbackAllowed = SiteDocumentSchema.safeParse({
      version: 1,
      spaceDid: space.did,
      dropboxPubKey: toBase64Url(dropbox.publicKey),
      profile: {
        name: 'Local Dev Clinic',
        timezone: 'UTC',
        logoUrl: 'http://localhost:5173/media/logo.webp',
      },
      services: [],
      openingHours: [],
    });
    expect(loopbackAllowed.success).toBe(true);

    const remoteHttpRejected = SiteDocumentSchema.safeParse({
      version: 1,
      spaceDid: space.did,
      dropboxPubKey: toBase64Url(dropbox.publicKey),
      profile: {
        name: 'Remote Insecure',
        timezone: 'UTC',
        logoUrl: 'http://localhost.evil.example/logo.webp',
      },
      services: [],
      openingHours: [],
    });
    expect(remoteHttpRejected.success).toBe(false);
  });
});
