import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

import {
  type CustomDomainDnsInstructions,
  CustomDomainSchema,
} from '@molecular/shims';

import type { ServerConfig } from '../config.js';

export const CUSTOM_DOMAIN_TXT_PREFIX = '_molecular-verify.';
export const CUSTOM_DOMAIN_TXT_VALUE_PREFIX = 'mol-verify=';
const DEFAULT_DNS_TIMEOUT_MS = 5_000;

const FORBIDDEN_TLDS = new Set(['localhost', 'local', 'internal', 'arpa', 'lan', 'home', 'invalid', 'example']);

export interface CustomDomainDnsResolver {
  resolveCname(hostname: string): Promise<string[]>;
  resolveTxt(hostname: string): Promise<string[][]>;
  resolve4(hostname: string): Promise<string[]>;
  resolve6(hostname: string): Promise<string[]>;
}

export interface CustomDomainVerificationResult {
  verified: boolean;
  routingMethod?: 'cname' | 'ip-match';
  error?: string;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error('DNS lookup timed out.'));
    }, timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export function createNodeDnsResolver(timeoutMs = DEFAULT_DNS_TIMEOUT_MS): CustomDomainDnsResolver {
  return {
    resolveCname: (hostname) => withTimeout(dns.resolveCname(hostname), timeoutMs),
    resolveTxt: (hostname) => withTimeout(dns.resolveTxt(hostname), timeoutMs),
    resolve4: (hostname) => withTimeout(dns.resolve4(hostname), timeoutMs),
    resolve6: (hostname) => withTimeout(dns.resolve6(hostname), timeoutMs),
  };
}

export function generateCustomDomainVerificationToken(): string {
  return crypto.randomBytes(20).toString('base64url');
}

export function buildCustomDomainDnsInstructions(
  domain: string,
  token: string,
  cnameTarget: string,
): CustomDomainDnsInstructions {
  const normalizedDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const normalizedTarget = cnameTarget.trim().toLowerCase().replace(/\.+$/, '');
  return {
    domain: normalizedDomain,
    cnameTarget: normalizedTarget,
    txtRecordHost: `${CUSTOM_DOMAIN_TXT_PREFIX}${normalizedDomain}`,
    txtRecordValue: `${CUSTOM_DOMAIN_TXT_VALUE_PREFIX}${token}`,
  };
}

function normalizeHostname(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

function matchesDomainOrSubdomain(candidate: string, base: string): boolean {
  const normalizedBase = normalizeHostname(base);
  if (!normalizedBase) {
    return false;
  }
  return candidate === normalizedBase || candidate.endsWith(`.${normalizedBase}`);
}

/**
 * Validates and normalizes a user-supplied custom domain, rejecting IP literals,
 * local/reserved TLDs, and any host belonging to the platform's own domains.
 */
export function normalizeAndValidateCustomDomain(
  raw: string,
  config: Pick<ServerConfig, 'coreDomain' | 'storefrontDomain' | 'cnameTarget'>,
): { ok: true; domain: string } | { ok: false; message: string } {
  const candidate = normalizeHostname(raw);

  if (net.isIP(candidate) !== 0) {
    return { ok: false, message: 'IP addresses cannot be used as custom domains.' };
  }

  const parsed = CustomDomainSchema.safeParse(candidate);
  if (!parsed.success) {
    return {
      ok: false,
      message: parsed.error.issues[0]?.message ?? 'Invalid custom domain format.',
    };
  }

  const domain = parsed.data;
  const labels = domain.split('.');
  const tld = labels[labels.length - 1] ?? '';
  if (FORBIDDEN_TLDS.has(tld)) {
    return { ok: false, message: `The ".${tld}" top-level domain cannot be used as a custom domain.` };
  }

  // Collect platform-owned domains that tenants cannot claim
  const platformDomains = new Set<string>([
    normalizeHostname(config.coreDomain),
    normalizeHostname(config.storefrontDomain),
    normalizeHostname(config.cnameTarget),
  ]);
  if (config.coreDomain.startsWith('app.') && config.coreDomain.length > 4) {
    platformDomains.add(normalizeHostname(config.coreDomain.slice(4)));
  }
  if (config.storefrontDomain.startsWith('sites.') && config.storefrontDomain.length > 6) {
    platformDomains.add(normalizeHostname(config.storefrontDomain.slice(6)));
  }

  for (const platformDomain of platformDomains) {
    if (matchesDomainOrSubdomain(domain, platformDomain)) {
      return {
        ok: false,
        message: 'Platform-owned domains cannot be attached as custom domains.',
      };
    }
  }

  return { ok: true, domain };
}

async function safeResolve<T>(fn: () => Promise<T>): Promise<T | null> {
  try {
    return await fn();
  } catch {
    return null;
  }
}

async function resolveAllIps(hostname: string, resolver: CustomDomainDnsResolver): Promise<string[]> {
  const [v4, v6] = await Promise.all([
    safeResolve(() => resolver.resolve4(hostname)),
    safeResolve(() => resolver.resolve6(hostname)),
  ]);
  const ips: string[] = [];
  if (v4) {
    for (const ip of v4) ips.push(ip.trim().toLowerCase());
  }
  if (v6) {
    for (const ip of v6) ips.push(ip.trim().toLowerCase());
  }
  return Array.from(new Set(ips));
}

/**
 * Verifies a custom domain using strict Option A checks:
 * 1. Ownership: `_molecular-verify.<domain>` TXT record contains `mol-verify=<token>`.
 * 2. Routing: CNAME points to `cnameTarget`, OR (for apex / flattened CNAME domains)
 *    all resolved A/AAAA IPs of `domain` match `cnameTarget`'s resolved IPs.
 */
export async function verifyCustomDomainDns(
  domain: string,
  expectedToken: string,
  cnameTarget: string,
  resolver: CustomDomainDnsResolver = createNodeDnsResolver(),
): Promise<CustomDomainVerificationResult> {
  const instructions = buildCustomDomainDnsInstructions(domain, expectedToken, cnameTarget);

  // 1. Verify TXT ownership record first
  const txtRecords = await safeResolve(() => resolver.resolveTxt(instructions.txtRecordHost));
  const flattenedTxt = (txtRecords ?? []).map((chunks) => chunks.join('').trim());
  if (!flattenedTxt.includes(instructions.txtRecordValue)) {
    return {
      verified: false,
      error: `Ownership TXT record not found at ${instructions.txtRecordHost}. Expected "${instructions.txtRecordValue}".`,
    };
  }

  // 2. Verify CNAME routing
  const cnames = await safeResolve(() => resolver.resolveCname(instructions.domain));
  const normalizedCnames = (cnames ?? []).map((entry) => normalizeHostname(entry));
  if (normalizedCnames.includes(instructions.cnameTarget)) {
    return { verified: true, routingMethod: 'cname' };
  }

  // 3. Fallback for apex / ALIAS / Cloudflare-flattened domains: verify A/AAAA IP match
  const [domainIps, targetIps] = await Promise.all([
    resolveAllIps(instructions.domain, resolver),
    resolveAllIps(instructions.cnameTarget, resolver),
  ]);

  if (domainIps.length > 0 && targetIps.length > 0) {
    const targetIpSet = new Set(targetIps);
    if (domainIps.every((ip) => targetIpSet.has(ip))) {
      return { verified: true, routingMethod: 'ip-match' };
    }
  }

  return {
    verified: false,
    error: `DNS routing does not point ${instructions.domain} to ${instructions.cnameTarget}. Add a CNAME record to ${instructions.cnameTarget} (or ALIAS/A record matching its IP).`,
  };
}
