import type {
  AuthorisationScheme,
  FingerprintScheme,
  LengthyEntry,
  NamespaceScheme,
  PayloadScheme,
  SubspaceScheme,
} from '@earthstar/willow';
import {
  type Entry,
  type GrowingBytes,
  orderBytes,
  type Path,
  type PathScheme,
  successorBytesFixedWidth,
} from '@jsr/earthstar__willow-utils';
import {
  concatBytes,
  decodeEd25519DidKey,
  type Ed25519KeyPair,
  encodeEd25519DidKey,
  sha256,
  utf8ToBytes,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';

const textDecoder = new TextDecoder();

export const MOLECULAR_PATH_SCHEME: PathScheme = {
  maxComponentLength: 128,
  maxComponentCount: 16,
  maxPathLength: 512,
};

export interface MolecularWillowSchemes {
  path: PathScheme;
  namespace: NamespaceScheme<Uint8Array>;
  subspace: SubspaceScheme<Uint8Array>;
  payload: PayloadScheme<Uint8Array>;
  authorisation: AuthorisationScheme<
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Ed25519KeyPair,
    Uint8Array
  >;
  fingerprint: FingerprintScheme<
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array
  >;
}

export type MolecularWillowEntry = Entry<Uint8Array, Uint8Array, Uint8Array>;

async function readFixedBytes(stream: GrowingBytes, length: number): Promise<Uint8Array> {
  await stream.nextAbsolute(length);
  const slice = stream.array.slice(0, length);
  stream.prune(length);
  return slice;
}

const fixed32Encoding = {
  encode: (value: Uint8Array): Uint8Array => {
    if (value.length !== 32) {
      throw new RangeError(`Expected 32-byte value, got ${value.length}.`);
    }
    return value;
  },
  decode: (bytes: Uint8Array): Uint8Array => bytes.slice(0, 32),
  encodedLength: (): number => 32,
  decodeStream: (stream: GrowingBytes): Promise<Uint8Array> => readFixedBytes(stream, 32),
};

const fixed64Encoding = {
  encode: (value: Uint8Array): Uint8Array => {
    if (value.length !== 64) {
      throw new RangeError(`Expected 64-byte signature, got ${value.length}.`);
    }
    return value;
  },
  decode: (bytes: Uint8Array): Uint8Array => bytes.slice(0, 64),
  encodedLength: (): number => 64,
  decodeStream: (stream: GrowingBytes): Promise<Uint8Array> => readFixedBytes(stream, 64),
};

/**
 * Converts a normalized slash-separated path (e.g. "/apps/appointments/123")
 * into a Willow Path (array of UTF-8 component Uint8Arrays).
 */
export function stringPathToWillowPath(rawPath: string): Path {
  const trimmed = rawPath.trim();
  if (trimmed === '' || trimmed === '/') {
    return [];
  }
  if (!trimmed.startsWith('/')) {
    throw new Error(`SpaceStore path must start with "/", received "${rawPath}".`);
  }

  const segments = trimmed.slice(1).split('/');
  const components: Uint8Array[] = [];

  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw new Error(`Invalid path segment "${segment}" in "${rawPath}".`);
    }
    const encoded = utf8ToBytes(segment);
    if (encoded.byteLength > MOLECULAR_PATH_SCHEME.maxComponentLength) {
      throw new RangeError(
        `Path segment "${segment}" exceeds max length (${MOLECULAR_PATH_SCHEME.maxComponentLength} bytes).`,
      );
    }
    components.push(encoded);
  }

  if (components.length > MOLECULAR_PATH_SCHEME.maxComponentCount) {
    throw new RangeError(`Path "${rawPath}" exceeds max component count.`);
  }

  return components;
}

export function willowPathToStringPath(path: Path): string {
  if (path.length === 0) {
    return '/';
  }
  return `/${path.map((component) => textDecoder.decode(component)).join('/')}`;
}

function uint64Be(value: bigint): Uint8Array {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, value, false);
  return new Uint8Array(buf);
}

function uint32Be(value: number): Uint8Array {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setUint32(0, value, false);
  return new Uint8Array(buf);
}

/**
 * Canonical binary framing of a Willow Entry for unambiguous Ed25519 signing.
 */
export function encodeWillowEntryForSigning(entry: MolecularWillowEntry): Uint8Array {
  const domain = utf8ToBytes('molecular/willow-entry/v1');
  const pathChunks: Uint8Array[] = [uint32Be(entry.path.length)];
  for (const component of entry.path) {
    pathChunks.push(uint32Be(component.byteLength), component);
  }

  return concatBytes(
    domain,
    entry.namespaceId,
    entry.subspaceId,
    ...pathChunks,
    uint64Be(entry.timestamp),
    uint64Be(entry.payloadLength),
    entry.payloadDigest,
  );
}

export function createMolecularWillowSchemes(options?: {
  isAuthorizedWriter?: (authorDid: string, entry: MolecularWillowEntry) => boolean | Promise<boolean>;
}): MolecularWillowSchemes {
  const namespace: NamespaceScheme<Uint8Array> = {
    ...fixed32Encoding,
    isEqual: (a, b) => orderBytes(a, b) === 0,
    defaultNamespaceId: new Uint8Array(32),
  };

  const subspace: SubspaceScheme<Uint8Array> = {
    ...fixed32Encoding,
    successor: successorBytesFixedWidth,
    order: orderBytes,
    minimalSubspaceId: new Uint8Array(32),
  };

  const payload: PayloadScheme<Uint8Array> = {
    ...fixed32Encoding,
    fromBytes: async (input) => {
      if (input instanceof Uint8Array) {
        return sha256(input);
      }
      const chunks: Uint8Array[] = [];
      for await (const chunk of input) {
        chunks.push(chunk);
      }
      return sha256(concatBytes(...chunks));
    },
    order: orderBytes,
    defaultDigest: new Uint8Array(32),
  };

  const authorisation: AuthorisationScheme<
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Ed25519KeyPair,
    Uint8Array
  > = {
    authorise: async (entry, signer) => {
      const signerPub = decodeEd25519DidKey(signer.did);
      if (orderBytes(signerPub, entry.subspaceId) !== 0) {
        throw new Error('Entry subspaceId does not match signer Ed25519 public key.');
      }
      const signingBytes = encodeWillowEntryForSigning(entry);
      return ed25519.sign(signingBytes, signer.privateKey);
    },
    isAuthorisedWrite: async (entry, token) => {
      if (token.length !== 64) {
        return false;
      }
      try {
        const signingBytes = encodeWillowEntryForSigning(entry);
        const signatureValid = ed25519.verify(token, signingBytes, entry.subspaceId);
        if (!signatureValid) {
          return false;
        }
        if (options?.isAuthorizedWriter) {
          const authorDid = encodeEd25519DidKey(entry.subspaceId);
          return await options.isAuthorizedWriter(authorDid, entry);
        }
        return true;
      } catch {
        return false;
      }
    },
    tokenEncoding: fixed64Encoding,
  };

  const fingerprint: FingerprintScheme<
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Uint8Array
  > = {
    fingerprintSingleton: async (lengthy: LengthyEntry<Uint8Array, Uint8Array, Uint8Array>) =>
      sha256(concatBytes(encodeWillowEntryForSigning(lengthy.entry), uint64Be(lengthy.available))),
    fingerprintCombine: (a, b) => {
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        out[i] = (a[i] ?? 0) ^ (b[i] ?? 0);
      }
      return out;
    },
    fingerprintFinalise: async (pre) => pre,
    neutral: new Uint8Array(32),
    neutralFinalised: new Uint8Array(32),
    isEqual: (a, b) => orderBytes(a, b) === 0,
    encoding: fixed32Encoding,
  };

  return {
    path: MOLECULAR_PATH_SCHEME,
    namespace,
    subspace,
    payload,
    authorisation,
    fingerprint,
  };
}
