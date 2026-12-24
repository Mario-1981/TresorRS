import dns from 'node:dns/promises';
import net from 'node:net';
import type { Request } from 'express';

// ============================================================================
// Bounded Sliding-Window Rate Limiter (Credential Stuffing & Brute-Force)
// ============================================================================
interface RateBucket {
  timestamps: number[];
  lastSeen: number;
}

export class SlidingWindowRateLimiter {
  private readonly maxHits: number;
  private readonly windowMs: number;
  private readonly maxBuckets: number;
  private readonly buckets = new Map<string, RateBucket>();

  constructor(options: { maxHits: number; windowMs: number; maxBuckets?: number }) {
    this.maxHits = options.maxHits;
    this.windowMs = options.windowMs;
    this.maxBuckets = options.maxBuckets ?? 5000;
  }

  private pruneBucket(bucket: RateBucket, now: number): void {
    const cutoff = now - this.windowMs;
    while (bucket.timestamps.length > 0 && bucket.timestamps[0] <= cutoff) {
      bucket.timestamps.shift();
    }
  }

  private pruneGlobal(now: number): void {
    if (this.buckets.size <= this.maxBuckets) return;
    const cutoff = now - this.windowMs;
    for (const [key, bucket] of this.buckets.entries()) {
      if (bucket.lastSeen <= cutoff || bucket.timestamps.length === 0) {
        this.buckets.delete(key);
      }
      if (this.buckets.size <= this.maxBuckets) break;
    }
    while (this.buckets.size > this.maxBuckets) {
      const oldest = this.buckets.keys().next().value;
      if (!oldest) break;
      this.buckets.delete(oldest);
    }
  }

  check(key: string): { allowed: boolean; retryAfterSeconds: number; remaining: number } {
    const now = Date.now();
    const bucket = this.buckets.get(key);
    if (!bucket) {
      return { allowed: true, retryAfterSeconds: 0, remaining: this.maxHits };
    }
    this.pruneBucket(bucket, now);
    if (bucket.timestamps.length === 0) {
      this.buckets.delete(key);
      return { allowed: true, retryAfterSeconds: 0, remaining: this.maxHits };
    }
    if (bucket.timestamps.length >= this.maxHits) {
      const retryMs = Math.max(1000, bucket.timestamps[0] + this.windowMs - now);
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil(retryMs / 1000),
        remaining: 0,
      };
    }
    return {
      allowed: true,
      retryAfterSeconds: 0,
      remaining: Math.max(0, this.maxHits - bucket.timestamps.length),
    };
  }

  record(key: string): { allowed: boolean; retryAfterSeconds: number; remaining: number } {
    const now = Date.now();
    this.pruneGlobal(now);
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = { timestamps: [], lastSeen: now };
      this.buckets.set(key, bucket);
    }
    this.pruneBucket(bucket, now);
    bucket.lastSeen = now;
    if (bucket.timestamps.length >= this.maxHits) {
      const retryMs = Math.max(1000, bucket.timestamps[0] + this.windowMs - now);
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil(retryMs / 1000),
        remaining: 0,
      };
    }
    bucket.timestamps.push(now);
    return {
      allowed: true,
      retryAfterSeconds: 0,
      remaining: Math.max(0, this.maxHits - bucket.timestamps.length),
    };
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }
}

export function getClientIp(req: Request): string {
  const ip = (req.ip || req.socket?.remoteAddress || 'unknown').trim();
  return ip.replace(/^::ffff:/i, '') || 'unknown';
}

// ============================================================================
// Safe Public Base URL (Prevents Host-Header / Redirect-URI Poisoning)
// ============================================================================
const SAFE_HOST_HEADER_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$/;

export function getSafePublicBaseUrl(req: Request): string {
  const envUrl = process.env.APP_URL?.trim();
  if (envUrl && !envUrl.includes('MY_APP_URL')) {
    try {
      const parsed = new URL(envUrl);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
      }
    } catch {
      // Fall through to validated request host
    }
  }

  const rawProto = ((req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() || req.protocol || 'http').toLowerCase();
  const proto = rawProto === 'https' ? 'https' : 'http';

  const rawHost = ((req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() || req.get('host') || 'localhost:3000').trim();
  if (rawHost.length <= 255) {
    const match = SAFE_HOST_HEADER_RE.exec(rawHost);
    if (match) {
      const portNum = match[1] ? Number(match[1]) : null;
      if (portNum === null || (portNum >= 1 && portNum <= 65535)) {
        try {
          return new URL(`${proto}://${rawHost}`).origin;
        } catch {
          // Fall through to safe default
        }
      }
    }
  }

  return `${proto}://localhost:${Number(process.env.PORT) || 3000}`;
}

// ============================================================================
// SSRF Protection: IPv4, IPv6, IPv4-Mapped IPv6 & DNS Resolution Validation
// ============================================================================
export interface SsrfCheckOptions {
  allowLoopback?: boolean;
  blockPrivateNetworks?: boolean;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function extractMappedIpv4FromIpv6(ip: string): string | null {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  // Dotted form: ::ffff:169.254.169.254
  const dotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(lower);
  if (dotted) {
    return dotted[1];
  }
  // Hex form (Node URL parser normalizes ::ffff:169.254.169.254 to ::ffff:a9fe:a9fe)
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
  if (hex) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

export function isBlockedIpAddress(rawIp: string, options: SsrfCheckOptions = {}): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!ip) return true;

  const blockPrivate =
    options.blockPrivateNetworks ?? process.env.SSRF_BLOCK_PRIVATE_NETWORKS?.trim().toLowerCase() === 'true';

  const mappedV4 = extractMappedIpv4FromIpv6(ip);
  if (mappedV4) {
    return isBlockedIpAddress(mappedV4, options);
  }

  const version = net.isIP(ip);
  if (version === 4) {
    const octets = parseIpv4Octets(ip);
    if (!octets) return true;
    const [a, b] = octets;

    // Cloud metadata & IPv4 link-local (169.254.0.0/16) — ALWAYS blocked
    if (a === 169 && b === 254) return true;
    // Multicast / reserved (224.0.0.0/4, 240.0.0.0/4) — ALWAYS blocked
    if (a >= 224) return true;
    // Unspecified (0.0.0.0/8) — ALWAYS blocked
    if (a === 0) return true;
    // Loopback (127.0.0.0/8)
    if (a === 127 && !options.allowLoopback) return true;

    if (blockPrivate) {
      if (a === 10) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 192 && b === 168) return true;
      if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    }
    return false;
  }

  if (version === 6) {
    // Unspecified (::) — ALWAYS blocked
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return true;
    // Loopback (::1)
    if ((ip === '::1' || ip === '0:0:0:0:0:0:0:1') && !options.allowLoopback) return true;
    // AWS IPv6 IMDS (fd00:ec2::254) — ALWAYS blocked
    if (ip === 'fd00:ec2::254') return true;
    // Link-local IPv6 (fe80::/10: fe80..febf) — ALWAYS blocked
    if (/^fe[89ab][0-9a-f]:/.test(ip)) return true;
    // Multicast (ff00::/8) — ALWAYS blocked
    if (ip.startsWith('ff')) return true;

    if (blockPrivate) {
      // Unique local addresses (fc00::/7)
      if (/^f[cd][0-9a-f]{2}:/.test(ip)) return true;
    }
    return false;
  }

  return false;
}

export function isBlockedHostname(hostname: string, options: SsrfCheckOptions = {}): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!h) return true;

  // Always block well-known cloud metadata hostnames
  if (
    h === 'metadata.google.internal' ||
    h === 'metadata.goog' ||
    h === 'metadata.azure.internal' ||
    h === 'instance-data' ||
    h === 'instance-data.ec2.internal' ||
    h.endsWith('.metadata.google.internal')
  ) {
    return true;
  }

  if (!options.allowLoopback) {
    if (h === 'localhost' || h.endsWith('.localhost')) {
      return true;
    }
  }

  if (net.isIP(h) !== 0 || extractMappedIpv4FromIpv6(h) !== null) {
    return isBlockedIpAddress(h, options);
  }

  return false;
}

/**
 * Resolves the hostname via DNS and verifies that none of the returned IPv4/IPv6
 * addresses point to blocked cloud-metadata, loopback, or (if enabled) private ranges.
 */
export async function assertSafeResolvedUrl(
  rawUrl: string,
  options: SsrfCheckOptions = {}
): Promise<void> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Ungültige Ziel-URL');
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (isBlockedHostname(host, options)) {
    throw new Error('Zieladresse ist aus Sicherheitsgründen (SSRF-Schutz) nicht zulässig');
  }

  // If already an IP literal, isBlockedHostname already validated it
  if (net.isIP(host) !== 0 || extractMappedIpv4FromIpv6(host) !== null) {
    return;
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    // Let the caller's fetch handle standard DNS-not-found errors cleanly
    return;
  }

  for (const rec of records) {
    if (isBlockedIpAddress(rec.address, options)) {
      throw new Error('Aufgelöste IP-Adresse ist aus Sicherheitsgründen (SSRF-Schutz) nicht zulässig');
    }
  }
}
