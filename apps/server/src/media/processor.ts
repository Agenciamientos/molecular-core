import sharp from 'sharp';

export const ALLOWED_PUBLIC_IMAGE_MIME_TYPES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/avif',
]);

const MAX_IMAGE_DIMENSION = 1600;
const MAX_INPUT_PIXELS = 25_000_000; // 25 MP decompression bomb guard

export interface ProcessedMediaAsset {
  bytes: Uint8Array;
  contentType: string;
  width?: number;
  height?: number;
}

/**
 * Validates and normalizes uploaded media according to visibility policy:
 * - `public`: decodes image with Sharp (magic-byte verified), strips all EXIF/XMP/ICC
 *   metadata, constrains dimensions, and re-encodes to WebP so free-tier public CDN
 *   origins never serve untrusted HTML/SVG/scripts.
 * - `encrypted-blob`: passes through opaque ciphertext bytes cleanly for future private
 *   binary attachment apps.
 */
export async function processMediaUpload(options: {
  rawBytes: Uint8Array;
  visibility: 'public' | 'encrypted-blob';
}): Promise<ProcessedMediaAsset> {
  if (options.rawBytes.byteLength === 0) {
    throw new Error('Empty media upload payload.');
  }

  if (options.visibility === 'encrypted-blob') {
    return {
      bytes: options.rawBytes,
      contentType: 'application/octet-stream',
    };
  }

  // Decode & verify genuine raster image bytes, strip metadata, resize, and convert to WebP
  const pipeline = sharp(options.rawBytes, {
    limitInputPixels: MAX_INPUT_PIXELS,
    failOn: 'error',
  });

  const metadata = await pipeline.metadata();
  if (!metadata.format || !['jpeg', 'png', 'webp', 'avif', 'heif'].includes(metadata.format)) {
    throw new Error(`Unsupported or unrecognized image format: "${metadata.format ?? 'unknown'}".`);
  }

  const { data, info } = await pipeline
    .rotate() // Apply EXIF orientation before stripping EXIF metadata
    .resize({
      width: MAX_IMAGE_DIMENSION,
      height: MAX_IMAGE_DIMENSION,
      fit: 'inside',
      withoutEnlargement: true,
    })
    .webp({ quality: 80, effort: 4 })
    .toBuffer({ resolveWithObject: true });

  return {
    bytes: new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
    contentType: 'image/webp',
    width: info.width,
    height: info.height,
  };
}
