import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { computeEtag, decryptS3Blob, deriveObfuscatedS3Key, encryptS3Blob } from './crypto.ts';
import type {
  S3ConfigInput,
  StorageBackendType,
  StorageMigrationReport,
  UserRecord,
} from './types.ts';

const SAFE_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;
const SAFE_STAGING_NAME_RE = /^[a-zA-Z0-9._-]{1,120}$/;
const SAFE_BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const SAFE_REGION_RE = /^[a-z0-9][a-z0-9-]{1,39}$/;
const SAFE_PREFIX_RE = /^[a-zA-Z0-9._/-]{0,120}$/;

const S3_TIMEOUT_MS = 15_000;

export interface StagingFileStat {
  size: number;
  mtime: Date;
}

export interface StorageSummary {
  objectCount: number;
  totalBytes: number;
}

export interface StorageProbeResult {
  latencyMs: number;
  endpointLabel: string;
  writeVerified: boolean;
  objectCount: number;
}

export interface VaultStorageAdapter {
  readonly backend: StorageBackendType;
  readVault(userId: string): Promise<Uint8Array>;
  writeVault(userId: string, bytes: Uint8Array): Promise<void>;
  deleteVault(userId: string): Promise<void>;
  vaultExists(userId: string): Promise<boolean>;
  statStaging(userId: string, filename: string): Promise<StagingFileStat | null>;
  readStaging(userId: string, filename: string): Promise<Uint8Array | null>;
  writeStaging(userId: string, filename: string, bytes: Uint8Array): Promise<void>;
  deleteStaging(userId: string, filename: string): Promise<void>;
  listVaultSummary(): Promise<StorageSummary>;
  testConnection(): Promise<StorageProbeResult>;
}

function assertSafeUserId(userId: string): void {
  if (!SAFE_ID_RE.test(userId)) {
    throw new Error('Ungültige Benutzer-ID für Tresorpfad');
  }
}

function assertSafeStagingFilename(filename: string): void {
  if (!SAFE_STAGING_NAME_RE.test(filename) || filename.includes('..')) {
    throw new Error('Ungültiger WebDAV-Dateiname');
  }
}

export function normalizeS3Prefix(raw?: string): string {
  const trimmed = String(raw || '').trim().replace(/^\/+/, '').replace(/\/+$/, '');
  if (!trimmed) return '';
  if (trimmed.includes('..') || !SAFE_PREFIX_RE.test(trimmed)) {
    throw new Error('Ungültiges S3-Präfix (erlaubt: Buchstaben, Ziffern, ., _, -, / ohne "..")');
  }
  return `${trimmed}/`;
}

export function isBlockedS3Host(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  // Always block cloud metadata endpoints (AWS/GCP/Azure IMDS)
  if (
    h === '169.254.169.254' ||
    h.startsWith('169.254.') ||
    h === 'metadata.google.internal' ||
    h === 'metadata.goog' ||
    h === 'fd00:ec2::254'
  ) {
    return true;
  }

  // Block loopback unless explicitly permitted for local integration tests / dev
  const allowLoopback = process.env.S3_ALLOW_LOOPBACK === 'true';
  if (!allowLoopback) {
    if (
      h === 'localhost' ||
      h.endsWith('.localhost') ||
      h === '127.0.0.1' ||
      h.startsWith('127.') ||
      h === '0.0.0.0' ||
      h === '::1' ||
      h === '::'
    ) {
      return true;
    }
  }
  return false;
}

export function validateS3Config(
  input: Partial<S3ConfigInput>,
  options: { requireSecret?: boolean } = {}
): S3ConfigInput {
  const region = String(input.region || 'eu-central-1').trim().toLowerCase();
  if (!SAFE_REGION_RE.test(region)) {
    throw new Error('Ungültige S3-Region (z. B. eu-central-1, auto, us-east-1)');
  }

  const bucket = String(input.bucket || '').trim().toLowerCase();
  if (!SAFE_BUCKET_RE.test(bucket) || bucket.includes('..')) {
    throw new Error('Ungültiger S3-Bucket-Name (3–63 Zeichen: Kleinbuchstaben, Ziffern, Bindestriche, Punkte)');
  }

  const rawEndpoint = String(input.endpoint || '').trim();
  const resolvedEndpoint = rawEndpoint || `https://s3.${region}.amazonaws.com`;

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(resolvedEndpoint);
  } catch {
    throw new Error('Ungültige S3-Endpoint-URL (z. B. https://s3.eu-central-1.amazonaws.com oder https://minio.intern:9000)');
  }

  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new Error('S3-Endpoint muss mit https:// oder http:// beginnen');
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error('S3-Endpoint darf keine eingebetteten Zugangsdaten enthalten');
  }
  if (isBlockedS3Host(parsedUrl.hostname)) {
    throw new Error('Dieser S3-Host ist aus Sicherheitsgründen (SSRF-Schutz) nicht zulässig');
  }

  const cleanEndpoint = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/+$/, '')}`;
  const prefix = normalizeS3Prefix(input.prefix);

  const accessKeyId = String(input.accessKeyId || '').trim();
  if (!accessKeyId || accessKeyId.length < 3 || accessKeyId.length > 128) {
    throw new Error('S3 Access Key ID ist erforderlich (3–128 Zeichen)');
  }

  const secretAccessKey = typeof input.secretAccessKey === 'string' ? input.secretAccessKey.trim() : '';
  if (options.requireSecret !== false && (!secretAccessKey || secretAccessKey.length < 6 || secretAccessKey.length > 256)) {
    throw new Error('S3 Secret Access Key ist erforderlich (6–256 Zeichen)');
  }

  // Default to path-style for custom non-AWS endpoints (MinIO, Hetzner, Garage, Ceph, R2) unless explicitly disabled
  const forcePathStyle =
    typeof input.forcePathStyle === 'boolean'
      ? input.forcePathStyle
      : !parsedUrl.hostname.endsWith('.amazonaws.com');

  const encryptObjects = Boolean(input.encryptObjects);
  const obfuscateKeys = Boolean(input.obfuscateKeys);

  return {
    endpoint: cleanEndpoint,
    region,
    bucket,
    prefix,
    accessKeyId,
    secretAccessKey,
    forcePathStyle,
    encryptObjects,
    obfuscateKeys,
  };
}

export function readEnvS3Config(): S3ConfigInput | null {
  const bucket = process.env.S3_BUCKET?.trim();
  const accessKeyId = process.env.S3_ACCESS_KEY_ID?.trim();
  const secretAccessKey = process.env.S3_SECRET_ACCESS_KEY?.trim();
  if (!bucket || !accessKeyId || !secretAccessKey) {
    return null;
  }
  const forcePathStyleEnv = process.env.S3_FORCE_PATH_STYLE?.trim().toLowerCase();
  const forcePathStyle =
    forcePathStyleEnv === 'true'
      ? true
      : forcePathStyleEnv === 'false'
        ? false
        : undefined;

  return validateS3Config({
    endpoint: process.env.S3_ENDPOINT?.trim() || '',
    region: process.env.S3_REGION?.trim() || 'eu-central-1',
    bucket,
    prefix: process.env.S3_PREFIX?.trim() || '',
    accessKeyId,
    secretAccessKey,
    forcePathStyle,
    encryptObjects: process.env.S3_ENCRYPT_OBJECTS?.trim().toLowerCase() === 'true',
    obfuscateKeys: process.env.S3_OBFUSCATE_KEYS?.trim().toLowerCase() === 'true',
  });
}

// ============================================================================
// Local Filesystem Vault Storage Adapter
// ============================================================================
export class LocalVaultStorageAdapter implements VaultStorageAdapter {
  readonly backend: StorageBackendType = 'local';
  readonly vaultsDir: string;
  readonly stagingDir: string;

  constructor(vaultsDir: string, stagingDir: string) {
    this.vaultsDir = path.resolve(vaultsDir);
    this.stagingDir = path.resolve(stagingDir);
  }

  private getSafeVaultPath(userId: string): string {
    assertSafeUserId(userId);
    const resolved = path.resolve(this.vaultsDir, `${userId}.kdbx`);
    if (!resolved.startsWith(this.vaultsDir + path.sep)) {
      throw new Error('Unzulässiger Dateipfad');
    }
    return resolved;
  }

  private getSafeStagingPath(userId: string, filename: string): string {
    assertSafeUserId(userId);
    assertSafeStagingFilename(filename);
    const userDir = path.resolve(this.stagingDir, userId);
    if (!userDir.startsWith(this.stagingDir + path.sep)) {
      throw new Error('Unzulässiges Staging-Verzeichnis');
    }
    const resolved = path.resolve(userDir, filename);
    if (!resolved.startsWith(userDir + path.sep)) {
      throw new Error('Unzulässiger Staging-Dateipfad');
    }
    return resolved;
  }

  async ensureDirectories(): Promise<void> {
    await fs.mkdir(this.vaultsDir, { recursive: true });
    await fs.mkdir(this.stagingDir, { recursive: true });
  }

  async readVault(userId: string): Promise<Uint8Array> {
    const buf = await fs.readFile(this.getSafeVaultPath(userId));
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  async writeVault(userId: string, bytes: Uint8Array): Promise<void> {
    await fs.mkdir(this.vaultsDir, { recursive: true });
    const filePath = this.getSafeVaultPath(userId);
    const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    await fs.writeFile(tmpPath, bytes, { mode: 0o600 });
    await fs.rename(tmpPath, filePath);
  }

  async deleteVault(userId: string): Promise<void> {
    try {
      await fs.unlink(this.getSafeVaultPath(userId));
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }
  }

  async vaultExists(userId: string): Promise<boolean> {
    try {
      await fs.access(this.getSafeVaultPath(userId));
      return true;
    } catch {
      return false;
    }
  }

  async statStaging(userId: string, filename: string): Promise<StagingFileStat | null> {
    try {
      const st = await fs.stat(this.getSafeStagingPath(userId, filename));
      return { size: st.size, mtime: st.mtime };
    } catch {
      return null;
    }
  }

  async readStaging(userId: string, filename: string): Promise<Uint8Array | null> {
    try {
      const buf = await fs.readFile(this.getSafeStagingPath(userId, filename));
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
      throw err;
    }
  }

  async writeStaging(userId: string, filename: string, bytes: Uint8Array): Promise<void> {
    const filePath = this.getSafeStagingPath(userId, filename);
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    await fs.writeFile(tmpPath, bytes, { mode: 0o600 });
    await fs.rename(tmpPath, filePath);
  }

  async deleteStaging(userId: string, filename: string): Promise<void> {
    try {
      await fs.unlink(this.getSafeStagingPath(userId, filename));
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }
  }

  async listVaultSummary(): Promise<StorageSummary> {
    try {
      const entries = await fs.readdir(this.vaultsDir, { withFileTypes: true });
      let objectCount = 0;
      let totalBytes = 0;
      for (const entry of entries) {
        if (!entry.isFile() || !entry.name.endsWith('.kdbx')) continue;
        try {
          const st = await fs.stat(path.join(this.vaultsDir, entry.name));
          objectCount++;
          totalBytes += st.size;
        } catch {
          // ignore concurrent unlink
        }
      }
      return { objectCount, totalBytes };
    } catch {
      return { objectCount: 0, totalBytes: 0 };
    }
  }

  async testConnection(): Promise<StorageProbeResult> {
    const started = performance.now();
    await this.ensureDirectories();
    const probePath = path.join(this.vaultsDir, `.tresor-probe-${crypto.randomUUID()}`);
    const probeBytes = crypto.randomBytes(32);
    try {
      await fs.writeFile(probePath, probeBytes, { mode: 0o600 });
      const readBack = await fs.readFile(probePath);
      if (!crypto.timingSafeEqual(probeBytes, readBack)) {
        throw new Error('Lokaler Schreib-/Lesetest fehlgeschlagen (Prüfsumme stimmt nicht überein)');
      }
    } finally {
      await fs.unlink(probePath).catch(() => undefined);
    }
    const summary = await this.listVaultSummary();
    return {
      latencyMs: Math.round(performance.now() - started),
      endpointLabel: path.relative(process.cwd(), this.vaultsDir) || this.vaultsDir,
      writeVerified: true,
      objectCount: summary.objectCount,
    };
  }
}

// ============================================================================
// AWS Signature Version 4 (SigV4) Helpers — Compatible with AWS S3, MinIO,
// Hetzner Object Storage, Cloudflare R2, Garage, Ceph RGW, Backblaze B2, Wasabi
// ============================================================================
function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function encodeS3Path(rawPath: string): string {
  return rawPath
    .split('/')
    .map((segment) => encodeRfc3986(segment))
    .join('/');
}

function sha256Hex(data: string | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function formatAmzDate(now: Date): { amzDate: string; dateStamp: string } {
  const iso = now.toISOString(); // 2026-12-09T12:34:56.789Z
  const dateStamp = iso.slice(0, 10).replace(/-/g, '');
  const timeStamp = iso.slice(11, 19).replace(/:/g, '');
  return {
    amzDate: `${dateStamp}T${timeStamp}Z`,
    dateStamp,
  };
}

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function extractXmlTag(xml: string, tag: string): string | null {
  const m = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'i').exec(xml);
  return m ? decodeXmlEntities(m[1].trim()) : null;
}

function formatS3Error(status: number, bodyText: string, operation: string): string {
  const code = extractXmlTag(bodyText, 'Code');
  const message = extractXmlTag(bodyText, 'Message');
  if (code === 'SignatureDoesNotMatch') {
    return `S3-Signatur ungültig (${operation}): Bitte Secret Access Key, Region und Path-Style-Option prüfen.`;
  }
  if (code === 'InvalidAccessKeyId') {
    return `S3 Access Key ID unbekannt (${operation}).`;
  }
  if (code === 'NoSuchBucket') {
    return `S3-Bucket existiert nicht (${operation}).`;
  }
  if (code === 'AccessDenied' || status === 403) {
    return `S3-Zugriff verweigert (${operation}, HTTP 403)${message ? `: ${message}` : ''}.`;
  }
  if (code && message) {
    return `S3-Fehler bei ${operation} (${code}, HTTP ${status}): ${message}`;
  }
  return `S3-Anfrage fehlgeschlagen (${operation}, HTTP ${status})`;
}

// ============================================================================
// Real S3-Compatible Vault Storage Adapter (SigV4 over HTTPS/HTTP)
// ============================================================================
export class S3VaultStorageAdapter implements VaultStorageAdapter {
  readonly backend: StorageBackendType = 's3';
  readonly config: S3ConfigInput;

  constructor(config: S3ConfigInput) {
    this.config = validateS3Config(config, { requireSecret: true });
  }

  buildVaultKey(userId: string): string {
    assertSafeUserId(userId);
    if (this.config.obfuscateKeys) {
      return `${this.config.prefix}blobs/${deriveObfuscatedS3Key('vault', userId)}`;
    }
    return `${this.config.prefix}vaults/${userId}.kdbx`;
  }

  buildStagingKey(userId: string, filename: string): string {
    assertSafeUserId(userId);
    assertSafeStagingFilename(filename);
    if (this.config.obfuscateKeys) {
      return `${this.config.prefix}tmp/${deriveObfuscatedS3Key('staging', `${userId}:${filename}`)}`;
    }
    return `${this.config.prefix}webdav-staging/${userId}/${filename}`;
  }

  getEndpointLabel(): string {
    const prefixSuffix = this.config.prefix ? `/${this.config.prefix}` : '/';
    return `s3://${this.config.bucket}${prefixSuffix} (${this.config.endpoint})`;
  }

  private buildRequestUrl(key: string, queryParams: Record<string, string> = {}): {
    url: URL;
    canonicalUri: string;
    canonicalQueryString: string;
  } {
    const base = new URL(this.config.endpoint);
    const basePath = base.pathname.replace(/\/+$/, '');
    const cleanKey = key.replace(/^\/+/, '');

    let canonicalUri: string;
    if (this.config.forcePathStyle) {
      const encodedBucket = encodeRfc3986(this.config.bucket);
      if (cleanKey) {
        canonicalUri = `${basePath}/${encodedBucket}/${encodeS3Path(cleanKey)}`;
      } else {
        canonicalUri = `${basePath}/${encodedBucket}`;
      }
    } else {
      base.hostname = `${this.config.bucket}.${base.hostname}`;
      if (cleanKey) {
        canonicalUri = `${basePath}/${encodeS3Path(cleanKey)}`;
      } else {
        canonicalUri = basePath || '/';
      }
    }

    if (!canonicalUri.startsWith('/')) {
      canonicalUri = `/${canonicalUri}`;
    }

    const sortedQuery = Object.entries(queryParams)
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => [encodeRfc3986(k), encodeRfc3986(v)] as const)
      .sort(([aK, aV], [bK, bV]) => (aK === bK ? aV.localeCompare(bV) : aK.localeCompare(bK)));

    const canonicalQueryString = sortedQuery.map(([k, v]) => `${k}=${v}`).join('&');

    const fullUrlStr = `${base.protocol}//${base.host}${canonicalUri}${
      canonicalQueryString ? `?${canonicalQueryString}` : ''
    }`;
    return {
      url: new URL(fullUrlStr),
      canonicalUri,
      canonicalQueryString,
    };
  }

  private async signedFetch(
    method: 'GET' | 'HEAD' | 'PUT' | 'DELETE',
    key: string,
    options: {
      query?: Record<string, string>;
      body?: Uint8Array;
      contentType?: string;
    } = {}
  ): Promise<Response> {
    const { url, canonicalUri, canonicalQueryString } = this.buildRequestUrl(key, options.query);
    if (isBlockedS3Host(url.hostname)) {
      throw new Error('Ziel-Host ist durch SSRF-Schutz blockiert');
    }

    const bodyBytes = options.body ?? new Uint8Array(0);
    const payloadHash = sha256Hex(bodyBytes);
    const { amzDate, dateStamp } = formatAmzDate(new Date());

    const headersToSign: Record<string, string> = {
      host: url.host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
    };
    if (options.contentType) {
      headersToSign['content-type'] = options.contentType;
    }

    const sortedHeaderNames = Object.keys(headersToSign).sort();
    const canonicalHeaders = sortedHeaderNames.map((name) => `${name}:${headersToSign[name].trim()}\n`).join('');
    const signedHeaders = sortedHeaderNames.join(';');

    const canonicalRequest = [
      method,
      canonicalUri,
      canonicalQueryString,
      canonicalHeaders,
      signedHeaders,
      payloadHash,
    ].join('\n');

    const credentialScope = `${dateStamp}/${this.config.region}/s3/aws4_request`;
    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest),
    ].join('\n');

    const kDate = hmacSha256(`AWS4${this.config.secretAccessKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, this.config.region);
    const kService = hmacSha256(kRegion, 's3');
    const kSigning = hmacSha256(kService, 'aws4_request');
    const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

    const authorization = `AWS4-HMAC-SHA256 Credential=${this.config.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const requestHeaders: Record<string, string> = {
      Authorization: authorization,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
    };
    if (options.contentType) {
      requestHeaders['Content-Type'] = options.contentType;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), S3_TIMEOUT_MS);
    try {
      return await fetch(url.toString(), {
        method,
        headers: requestHeaders,
        body: method === 'PUT' ? Buffer.from(bodyBytes) : undefined,
        redirect: 'error',
        signal: controller.signal,
      });
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new Error(`S3-Zeitüberschreitung nach ${Math.round(S3_TIMEOUT_MS / 1000)} Sekunden (${this.config.endpoint})`);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`S3-Verbindungsfehler (${this.config.endpoint}): ${msg}`);
    } finally {
      clearTimeout(timer);
    }
  }

  private async getObject(key: string): Promise<Uint8Array | null> {
    const res = await this.signedFetch('GET', key);
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(formatS3Error(res.status, errText, 'GetObject'));
    }
    const ab = await res.arrayBuffer();
    return new Uint8Array(ab);
  }

  private async headObject(key: string): Promise<StagingFileStat | null> {
    const res = await this.signedFetch('HEAD', key);
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      throw new Error(formatS3Error(res.status, '', 'HeadObject'));
    }
    const size = Number(res.headers.get('content-length') || 0);
    const lastModRaw = res.headers.get('last-modified');
    const parsedDate = lastModRaw ? new Date(lastModRaw) : new Date();
    const mtime = Number.isNaN(parsedDate.getTime()) ? new Date() : parsedDate;
    return { size: Number.isFinite(size) ? size : 0, mtime };
  }

  private async putObject(key: string, bytes: Uint8Array, contentType: string): Promise<void> {
    const res = await this.signedFetch('PUT', key, { body: bytes, contentType });
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(formatS3Error(res.status, errText, 'PutObject'));
    }
  }

  private async deleteObject(key: string): Promise<void> {
    const res = await this.signedFetch('DELETE', key);
    if (res.status === 404 || res.status === 204 || res.status === 200) {
      return;
    }
    const errText = await res.text().catch(() => '');
    throw new Error(formatS3Error(res.status, errText, 'DeleteObject'));
  }

  async readVault(userId: string): Promise<Uint8Array> {
    const raw = await this.getObject(this.buildVaultKey(userId));
    if (!raw) {
      throw new Error(`Tresordatei für Benutzer "${userId}" nicht im S3-Bucket "${this.config.bucket}" gefunden`);
    }
    return this.config.encryptObjects ? decryptS3Blob(raw, `vault:${userId}`) : raw;
  }

  async writeVault(userId: string, bytes: Uint8Array): Promise<void> {
    const payload = this.config.encryptObjects ? encryptS3Blob(bytes, `vault:${userId}`) : bytes;
    const contentType =
      this.config.encryptObjects || this.config.obfuscateKeys
        ? 'application/octet-stream'
        : 'application/x-keepass2';
    await this.putObject(this.buildVaultKey(userId), payload, contentType);
  }

  async deleteVault(userId: string): Promise<void> {
    await this.deleteObject(this.buildVaultKey(userId));
  }

  async vaultExists(userId: string): Promise<boolean> {
    const stat = await this.headObject(this.buildVaultKey(userId));
    return stat !== null;
  }

  async statStaging(userId: string, filename: string): Promise<StagingFileStat | null> {
    const stat = await this.headObject(this.buildStagingKey(userId, filename));
    if (!stat) return null;
    if (this.config.encryptObjects) {
      // Subtract 28-byte AES-256-GCM envelope overhead (12B IV + 16B auth tag) to report logical plaintext size
      return { size: Math.max(0, stat.size - 28), mtime: stat.mtime };
    }
    return stat;
  }

  async readStaging(userId: string, filename: string): Promise<Uint8Array | null> {
    const raw = await this.getObject(this.buildStagingKey(userId, filename));
    if (!raw) return null;
    return this.config.encryptObjects ? decryptS3Blob(raw, `staging:${userId}:${filename}`) : raw;
  }

  async writeStaging(userId: string, filename: string, bytes: Uint8Array): Promise<void> {
    const payload = this.config.encryptObjects ? encryptS3Blob(bytes, `staging:${userId}:${filename}`) : bytes;
    await this.putObject(this.buildStagingKey(userId, filename), payload, 'application/octet-stream');
  }

  async deleteStaging(userId: string, filename: string): Promise<void> {
    await this.deleteObject(this.buildStagingKey(userId, filename));
  }

  async listVaultSummary(): Promise<StorageSummary> {
    const listPrefix = this.config.obfuscateKeys
      ? `${this.config.prefix}blobs/`
      : `${this.config.prefix}vaults/`;
    const obfuscatedBlobRe = /\/[a-f0-9]{64}$/;
    let objectCount = 0;
    let totalBytes = 0;
    let continuationToken: string | undefined;

    for (let page = 0; page < 50; page++) {
      const query: Record<string, string> = {
        'list-type': '2',
        prefix: listPrefix,
        'max-keys': '1000',
      };
      if (continuationToken) {
        query['continuation-token'] = continuationToken;
      }

      const res = await this.signedFetch('GET', '', { query });
      const xml = await res.text();
      if (!res.ok) {
        throw new Error(formatS3Error(res.status, xml, 'ListObjectsV2'));
      }

      const contentsRe = /<Contents>([\s\S]*?)<\/Contents>/gi;
      let match: RegExpExecArray | null;
      while ((match = contentsRe.exec(xml)) !== null) {
        const block = match[1];
        const key = extractXmlTag(block, 'Key') || '';
        const sizeStr = extractXmlTag(block, 'Size') || '0';
        const matchesVault = this.config.obfuscateKeys ? obfuscatedBlobRe.test(key) : key.endsWith('.kdbx');
        if (matchesVault) {
          objectCount++;
          totalBytes += Number(sizeStr) || 0;
        }
      }

      const truncated = extractXmlTag(xml, 'IsTruncated')?.toLowerCase() === 'true';
      const nextToken = extractXmlTag(xml, 'NextContinuationToken') || undefined;
      if (!truncated || !nextToken) {
        break;
      }
      continuationToken = nextToken;
    }

    return { objectCount, totalBytes };
  }

  async testConnection(): Promise<StorageProbeResult> {
    const started = performance.now();
    const probeId = crypto.randomBytes(16).toString('hex');
    const probeKey = this.config.obfuscateKeys
      ? `${this.config.prefix}tmp/${probeId}`
      : `${this.config.prefix}.tresor-healthcheck-${probeId}`;
    const probePlain = crypto.randomBytes(32);
    const probePayload = this.config.encryptObjects ? encryptS3Blob(probePlain, `probe:${probeId}`) : probePlain;

    // 1. Verify write, read, optional AES-256-GCM envelope decryption & byte-level integrity + delete permissions
    await this.putObject(probeKey, probePayload, 'application/octet-stream');
    try {
      const rawBack = await this.getObject(probeKey);
      if (!rawBack) {
        throw new Error('S3-Integritätstest fehlgeschlagen: Probe-Objekt konnte nicht zurückgelesen werden');
      }
      const readBack = this.config.encryptObjects ? decryptS3Blob(rawBack, `probe:${probeId}`) : rawBack;
      if (readBack.byteLength !== probePlain.byteLength || !crypto.timingSafeEqual(probePlain, readBack)) {
        throw new Error('S3-Integritätstest fehlgeschlagen: Gelesene Bytes stimmen nicht mit geschriebenen Bytes überein');
      }
    } finally {
      await this.deleteObject(probeKey).catch(() => undefined);
    }

    // 2. Verify ListObjectsV2 permissions and count existing KDBX vaults
    const summary = await this.listVaultSummary();

    return {
      latencyMs: Math.round(performance.now() - started),
      endpointLabel: this.getEndpointLabel(),
      writeVerified: true,
      objectCount: summary.objectCount,
    };
  }
}

function isSamePhysicalVaultKey(source: VaultStorageAdapter, target: VaultStorageAdapter, userId: string): boolean {
  if (source instanceof S3VaultStorageAdapter && target instanceof S3VaultStorageAdapter) {
    return (
      source.config.endpoint === target.config.endpoint &&
      source.config.bucket === target.config.bucket &&
      source.buildVaultKey(userId) === target.buildVaultKey(userId)
    );
  }
  return source.backend === 'local' && target.backend === 'local';
}

// ============================================================================
// Bidirectional Vault Migration (Local <-> S3 & S3 <-> S3) with SHA-256 Check
// ============================================================================
export async function migrateVaultFilesBetweenAdapters(
  source: VaultStorageAdapter,
  target: VaultStorageAdapter,
  users: UserRecord[],
  options: { deleteSource?: boolean; switchActive?: boolean } = {}
): Promise<StorageMigrationReport> {
  const started = performance.now();
  let vaultsMigrated = 0;
  let vaultsSkipped = 0;
  let bytesTransferred = 0;
  const deletableSourceUserIds: string[] = [];

  for (const user of users) {
    const existsInSource = await source.vaultExists(user.id);
    if (!existsInSource) {
      // If user vault already exists in target, count as skipped; otherwise fail safely
      const existsInTarget = await target.vaultExists(user.id);
      if (existsInTarget) {
        vaultsSkipped++;
        continue;
      }
      throw new Error(`Tresordatei für Benutzer "${user.username}" fehlt im Quellspeicher`);
    }

    const bytes = await source.readVault(user.id);
    const sourceEtag = computeEtag(bytes);

    await target.writeVault(user.id, bytes);

    // Mandatory read-back SHA-256 verification on target (also verifies AES-256-GCM decryption if enabled)
    const targetBytes = await target.readVault(user.id);
    const targetEtag = computeEtag(targetBytes);
    if (sourceEtag !== targetEtag || targetBytes.byteLength !== bytes.byteLength) {
      throw new Error(
        `Integritätsprüfung fehlgeschlagen für Benutzer "${user.username}" (SHA-256 stimmt nach Übertragung nicht überein)`
      );
    }

    vaultsMigrated++;
    bytesTransferred += bytes.byteLength;
    // Never delete source if target overwrote the exact same physical object key in-place
    if (!isSamePhysicalVaultKey(source, target, user.id)) {
      deletableSourceUserIds.push(user.id);
    }
  }

  const shouldDeleteSource = Boolean(
    options.deleteSource && options.switchActive !== false && deletableSourceUserIds.length > 0
  );
  if (shouldDeleteSource) {
    for (const userId of deletableSourceUserIds) {
      await source.deleteVault(userId).catch(() => undefined);
    }
  }

  return {
    id: `smig_${crypto.randomBytes(6).toString('hex')}`,
    sourceBackend: source.backend,
    targetBackend: target.backend,
    vaultsMigrated,
    vaultsSkipped,
    bytesTransferred,
    verified: true,
    switchedActive: options.switchActive !== false,
    deletedSource: shouldDeleteSource,
    durationMs: Math.round(performance.now() - started),
    migratedAt: new Date().toISOString(),
  };
}
