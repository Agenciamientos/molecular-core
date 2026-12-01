import { z } from 'zod';

import { isValidEd25519DidKey } from '../identity/did-key.js';

const UNSAFE_HTML_PATTERN = /<\s*(script|iframe|object|embed|style|link|meta)\b|on[a-z]+\s*=/i;

const SafeTextSchema = (maxLength: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(maxLength)
    .refine((value) => !UNSAFE_HTML_PATTERN.test(value), {
      message: 'Raw HTML tags or inline event handlers are not permitted on free-tier storefronts.',
    });

export function isSafeMediaUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'https:') {
      return true;
    }
    if (parsed.protocol === 'http:') {
      return (
        parsed.hostname === 'localhost' ||
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === '[::1]'
      );
    }
    return false;
  } catch {
    return false;
  }
}

export const SafeHttpsUrlSchema = z
  .string()
  .url()
  .refine(isSafeMediaUrl, {
    message: 'Storefront media URLs must use https:// (or loopback http://localhost for local dev).',
  });

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const DayOfWeekSchema = z.enum(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']);
export type DayOfWeek = z.infer<typeof DayOfWeekSchema>;

const Time24hSchema = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, {
  message: 'Expected HH:MM 24-hour time format.',
});

export const StorefrontServiceSchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  name: SafeTextSchema(120),
  description: SafeTextSchema(600).optional(),
  durationMinutes: z.number().int().min(5).max(1440),
  price: z
    .object({
      amount: z.number().nonnegative(),
      currency: z.string().regex(/^[A-Z]{3}$/),
    })
    .optional(),
  imageUrl: SafeHttpsUrlSchema.optional(),
});
export type StorefrontService = z.infer<typeof StorefrontServiceSchema>;

export const OpeningHoursSchema = z.object({
  dayOfWeek: z.array(DayOfWeekSchema).min(1).max(7),
  opens: Time24hSchema,
  closes: Time24hSchema,
});

/**
 * Anonymous busy intervals only — never customer names, contact info, or notes (Spec 03 §3).
 */
export const BusySlotSchema = z.object({
  start: z.string().datetime(),
  durationMinutes: z.number().int().min(5).max(1440),
});

export const StorefrontGalleryPhotoSchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  url: SafeHttpsUrlSchema,
  caption: SafeTextSchema(200).optional(),
});
export type StorefrontGalleryPhoto = z.infer<typeof StorefrontGalleryPhotoSchema>;

export const StorefrontSectionKindSchema = z.enum(['offer', 'notice', 'text']);
export type StorefrontSectionKind = z.infer<typeof StorefrontSectionKindSchema>;

export const StorefrontSectionSchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  kind: StorefrontSectionKindSchema,
  title: SafeTextSchema(120),
  badge: SafeTextSchema(40).optional(),
  /** Rendered via Safe Markdown (zero raw HTML). */
  body: SafeTextSchema(4000),
  imageUrl: SafeHttpsUrlSchema.optional(),
  ctaLabel: SafeTextSchema(60).optional(),
  ctaTarget: z.enum(['booking', 'contact']).optional(),
});
export type StorefrontSection = z.infer<typeof StorefrontSectionSchema>;

export const StorefrontTagSlugSchema = z.string().regex(/^[a-z0-9][a-z0-9-]{0,47}$/, {
  message: 'Tag slug must use lowercase letters, numbers, and hyphens only.',
});

export const StorefrontNavAnchorTargetSchema = z.enum([
  'home',
  'services',
  'gallery',
  'hours',
  'posts',
]);
export type StorefrontNavAnchorTarget = z.infer<typeof StorefrontNavAnchorTargetSchema>;

export const StorefrontNavItemSchema = z.discriminatedUnion('kind', [
  z.object({
    id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
    kind: z.literal('anchor'),
    label: SafeTextSchema(40),
    target: StorefrontNavAnchorTargetSchema,
  }),
  z.object({
    id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
    kind: z.literal('tag-collection'),
    label: SafeTextSchema(40),
    tag: StorefrontTagSlugSchema,
    description: SafeTextSchema(600).optional(),
    showOnHome: z.boolean().default(false),
  }),
]);
export type StorefrontNavItem = z.infer<typeof StorefrontNavItemSchema>;

export const STOREFRONT_THEME_IDS = ['classic', 'warm', 'modern', 'dark', 'plum', 'mono'] as const;
export const StorefrontThemeIdSchema = z.enum(STOREFRONT_THEME_IDS);
export type StorefrontThemeId = z.infer<typeof StorefrontThemeIdSchema>;

export const SiteDocumentSchema = z.object({
  version: z.literal(1),
  spaceDid: DidKeySchema,
  dropboxPubKey: z.string().min(1),
  profile: z.object({
    name: SafeTextSchema(120),
    tagline: SafeTextSchema(240).optional(),
    description: SafeTextSchema(4000).optional(),
    locale: z.string().regex(/^[a-z]{2}(-[A-Z]{2})?$/).default('en'),
    timezone: z.string().min(1).max(64),
    logoUrl: SafeHttpsUrlSchema.optional(),
    coverImageUrl: SafeHttpsUrlSchema.optional(),
    theme: StorefrontThemeIdSchema.optional(),
  }),
  services: z.array(StorefrontServiceSchema).max(50),
  openingHours: z.array(OpeningHoursSchema).max(14),
  busySlots: z.array(BusySlotSchema).max(500).default([]),
  gallery: z.array(StorefrontGalleryPhotoSchema).max(16).optional(),
  sections: z.array(StorefrontSectionSchema).max(10).optional(),
  navigation: z.array(StorefrontNavItemSchema).max(8).optional(),
  contactEnabled: z.boolean().default(true),
  /** Optional toggle to show/hide Services & Booking schedule on the public page (defaults to true when services exist). */
  bookingsEnabled: z.boolean().optional(),
});
export type SiteDocument = z.infer<typeof SiteDocumentSchema>;

const SCHEMA_ORG_DAY_MAP: Record<DayOfWeek, string> = {
  Mon: 'Monday',
  Tue: 'Tuesday',
  Wed: 'Wednesday',
  Thu: 'Thursday',
  Fri: 'Friday',
  Sat: 'Saturday',
  Sun: 'Sunday',
};

/**
 * Emits Schema.org JSON-LD (LocalBusiness + Service + OpeningHoursSpecification)
 * directly from a validated site.json document.
 */
export function toSchemaOrgJsonLd(site: SiteDocument, storefrontUrl: string): Record<string, unknown> {
  const validated = SiteDocumentSchema.parse(site);
  return {
    '@context': 'https://schema.org',
    '@type': 'LocalBusiness',
    name: validated.profile.name,
    ...(validated.profile.tagline ? { slogan: validated.profile.tagline } : {}),
    ...(validated.profile.description ? { description: validated.profile.description } : {}),
    ...(validated.profile.logoUrl ? { image: validated.profile.logoUrl } : {}),
    url: storefrontUrl,
    openingHoursSpecification: validated.openingHours.map((oh) => ({
      '@type': 'OpeningHoursSpecification',
      dayOfWeek: oh.dayOfWeek.map((d) => SCHEMA_ORG_DAY_MAP[d]),
      opens: oh.opens,
      closes: oh.closes,
    })),
    hasOfferCatalog: {
      '@type': 'OfferCatalog',
      name: 'Services',
      itemListElement: validated.services.map((svc) => ({
        '@type': 'Offer',
        ...(svc.price
          ? {
              price: svc.price.amount,
              priceCurrency: svc.price.currency,
            }
          : {}),
        itemOffered: {
          '@type': 'Service',
          name: svc.name,
          ...(svc.description ? { description: svc.description } : {}),
          ...(svc.imageUrl ? { image: svc.imageUrl } : {}),
        },
      })),
    },
  };
}
