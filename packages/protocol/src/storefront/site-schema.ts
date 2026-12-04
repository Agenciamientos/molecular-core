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

export const CurrencyCodeSchema = z.string().regex(/^[A-Z]{3}$/, {
  message: 'Expected 3-letter uppercase ISO-4217 currency code (e.g. USD, GTQ, EUR).',
});

export const StorefrontServiceSchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  name: SafeTextSchema(120),
  description: SafeTextSchema(600).optional(),
  durationMinutes: z.number().int().min(5).max(1440),
  price: z
    .object({
      amount: z.number().nonnegative(),
      currency: CurrencyCodeSchema,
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

export const STOREFRONT_GALLERY_THEME_IDS = [
  'classic',
  'swiss',
  'glass',
  'bento',
  'terminal',
  'editorial',
  'brutalist',
] as const;
export const StorefrontGalleryThemeIdSchema = z.enum(STOREFRONT_GALLERY_THEME_IDS);
export type StorefrontGalleryThemeId = z.infer<typeof StorefrontGalleryThemeIdSchema>;

export const LEGACY_STOREFRONT_THEME_IDS = ['warm', 'modern', 'dark', 'plum', 'mono'] as const;
export type LegacyStorefrontThemeId = (typeof LEGACY_STOREFRONT_THEME_IDS)[number];

export const STOREFRONT_THEME_IDS = [
  ...STOREFRONT_GALLERY_THEME_IDS,
  ...LEGACY_STOREFRONT_THEME_IDS,
] as const;
export const StorefrontThemeIdSchema = z.enum(STOREFRONT_THEME_IDS);
export type StorefrontThemeId = z.infer<typeof StorefrontThemeIdSchema>;

export const STOREFRONT_LOGO_PLACEMENTS = [
  'auto',
  'hero-and-nav',
  'nav-and-footer',
  'footer-only',
] as const;
export const StorefrontLogoPlacementSchema = z.enum(STOREFRONT_LOGO_PLACEMENTS);
export type StorefrontLogoPlacement = z.infer<typeof StorefrontLogoPlacementSchema>;

export const STOREFRONT_PALETTE_IDS = [
  // Classic (Generic)
  'classic',
  'warm',
  'modern',
  'dark',
  'plum',
  'mono',
  // Swiss Flat
  'alabaster',
  'obsidian',
  'cobalt',
  'vermilion',
  // Frosted Glass
  'aurora',
  'midnight',
  'rosewater',
  'arctic',
  // Soft Bento
  'cloud',
  'graphite',
  'sage',
  'sand',
  // Technical / Sci-Fi HUD
  'phosphor',
  'cyber',
  'amber',
  'blueprint',
  // Warm Studio / Editorial
  'linen',
  'espresso',
  'botanical',
  'ink',
  // Neo-Brutalist
  'acid',
  'paper',
  'cobalt-pop',
  'night-volt',
] as const;
export const StorefrontPaletteIdSchema = z.enum(STOREFRONT_PALETTE_IDS);
export type StorefrontPaletteId = z.infer<typeof StorefrontPaletteIdSchema>;

export const STOREFRONT_THEME_PALETTES: Readonly<
  Record<StorefrontGalleryThemeId, readonly StorefrontPaletteId[]>
> = {
  classic: ['classic', 'warm', 'modern', 'dark', 'plum', 'mono'],
  swiss: ['alabaster', 'obsidian', 'cobalt', 'vermilion'],
  glass: ['aurora', 'midnight', 'rosewater', 'arctic'],
  bento: ['cloud', 'graphite', 'sage', 'sand'],
  terminal: ['phosphor', 'cyber', 'amber', 'blueprint'],
  editorial: ['linen', 'espresso', 'botanical', 'ink'],
  brutalist: ['acid', 'paper', 'cobalt-pop', 'night-volt'],
};

const LEGACY_THEME_SET: ReadonlySet<string> = new Set(LEGACY_STOREFRONT_THEME_IDS);

/**
 * Resolves a stored `(theme, palette)` pair to a canonical gallery theme and
 * valid palette for that theme, preserving full backward compatibility with
 * legacy theme ids (`warm`, `modern`, `dark`, `plum`, `mono`).
 */
export function resolveStorefrontThemeSelection(
  theme?: StorefrontThemeId,
  palette?: StorefrontPaletteId,
): { theme: StorefrontGalleryThemeId; palette: StorefrontPaletteId } {
  if (theme && LEGACY_THEME_SET.has(theme)) {
    const allowed = STOREFRONT_THEME_PALETTES.classic;
    const resolvedPalette =
      palette && allowed.includes(palette) ? palette : (theme as StorefrontPaletteId);
    return { theme: 'classic', palette: resolvedPalette };
  }
  const galleryTheme: StorefrontGalleryThemeId =
    theme && theme in STOREFRONT_THEME_PALETTES
      ? (theme as StorefrontGalleryThemeId)
      : 'classic';
  const allowed = STOREFRONT_THEME_PALETTES[galleryTheme];
  const resolvedPalette =
    palette && allowed.includes(palette) ? palette : allowed[0]!;
  return { theme: galleryTheme, palette: resolvedPalette };
}

export const POST_STATUSES = ['published', 'draft'] as const;
export const PostStatusSchema = z.enum(POST_STATUSES);
export type PostStatus = z.infer<typeof PostStatusSchema>;

export const POST_COMMENTS_MODES = ['closed', 'moderated', 'open'] as const;
export const PostCommentsModeSchema = z.enum(POST_COMMENTS_MODES);
export type PostCommentsMode = z.infer<typeof PostCommentsModeSchema>;

export const RESERVED_POST_SLUGS = new Set(['tag', 'feed', 'rss', 'atom', 'json']);

export const PostSlugSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(80)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, {
    message: 'Post slug must contain lowercase letters, numbers, and single hyphens only.',
  })
  .refine((slug) => !RESERVED_POST_SLUGS.has(slug), {
    message: 'Post slug is reserved.',
  });

export const StorefrontPostsConfigSchema = z.object({
  likesEnabled: z.boolean().default(false),
  commentsMode: PostCommentsModeSchema.default('closed'),
});
export type StorefrontPostsConfig = z.infer<typeof StorefrontPostsConfigSchema>;

export interface SignedPostCommentPayload {
  spaceDid: string;
  postId: string;
  authorDid: string;
  authorLabel: string;
  authorHandle?: string;
  body: string;
  createdAt: string;
  nonce: string;
}

/**
 * Builds the canonical UTF-8 message bytes signed by a commenter's Ed25519 key.
 */
export function buildSignedPostCommentMessage(payload: SignedPostCommentPayload): Uint8Array {
  const canonical = JSON.stringify([
    'molecular:post-comment:v1',
    payload.spaceDid,
    payload.postId,
    payload.authorDid,
    payload.authorLabel,
    payload.authorHandle ?? '',
    payload.body,
    payload.createdAt,
    payload.nonce,
  ]);
  return new TextEncoder().encode(canonical);
}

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
    currency: CurrencyCodeSchema.optional(),
    logoUrl: SafeHttpsUrlSchema.optional(),
    logoPlacement: StorefrontLogoPlacementSchema.optional(),
    coverImageUrl: SafeHttpsUrlSchema.optional(),
    theme: StorefrontThemeIdSchema.optional(),
    palette: StorefrontPaletteIdSchema.optional(),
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
  /** Space-level defaults for public posts (likes disabled and comments closed by default). */
  posts: StorefrontPostsConfigSchema.optional(),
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
