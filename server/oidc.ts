import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { assertSafeResolvedUrl, isBlockedHostname } from './security.ts';
import type { SsoConfig } from './types.ts';

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri: string;
  end_session_endpoint?: string;
  scopes_supported?: string[];
  code_challenge_methods_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
}

interface JwkKey {
  kty: string;
  kid?: string;
  use?: string;
  key_ops?: unknown;
  alg?: string;
  crv?: string;
  pub?: unknown;
  [key: string]: unknown;
}

interface PendingOidcAuth {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  issuerUrl: string;
  clientId: string;
  discovery: OidcDiscoveryDocument;
  createdAt: number;
  expiresAt: number;
}

interface PendingSsoExchange {
  token: string;
  userId: string;
  provisioned: boolean;
  expiresAt: number;
}

export interface VerifiedOidcIdentity {
  issuer: string;
  sub: string;
  subject: string;
  email: string;
  emailVerified?: boolean;
  displayName: string;
  preferredUsername?: string;
  groups: string[];
}

const DISCOVERY_TTL_MS = 5 * 60 * 1000;
const JWKS_TTL_MS = 5 * 60 * 1000;
const PENDING_AUTH_TTL_MS = 10 * 60 * 1000;
const EXCHANGE_CODE_TTL_MS = 60 * 1000;
const MAX_PENDING_AUTHS = 1000;
const MAX_EXCHANGE_CODES = 1000;
const CLOCK_SKEW_SEC = 60;

const discoveryCache = new Map<string, { doc: OidcDiscoveryDocument; expiresAt: number }>();
const jwksCache = new Map<string, { keys: JwkKey[]; expiresAt: number }>();
const pendingAuths = new Map<string, PendingOidcAuth>();
const exchangeCodes = new Map<string, PendingSsoExchange>();

function allowInsecureOidc(): boolean {
  return process.env.OIDC_ALLOW_INSECURE_HTTP === 'true';
}

export function isSafeOidcUrl(raw: string, allowEmpty = false): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return allowEmpty;
  try {
    const parsed = new URL(trimmed);
    const insecureAllowed = allowInsecureOidc();
    if (parsed.protocol !== 'https:' && !(insecureAllowed && parsed.protocol === 'http:')) {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (isBlockedHostname(host, { allowLoopback: insecureAllowed })) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function normalizeIssuerUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  const suffix = '/.well-known/openid-configuration';
  if (trimmed.toLowerCase().endsWith(suffix)) {
    return trimmed.slice(0, -suffix.length);
  }
  return trimmed;
}

function buildDiscoveryUrl(issuerUrl: string): string {
  const base = normalizeIssuerUrl(issuerUrl);
  return `${base}/.well-known/openid-configuration`;
}

function normalizeIssuerCompare(url: string): string {
  return url.trim().replace(/\/+$/, '');
}

function base64UrlToBuffer(input: string): Buffer {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function pruneExpiredMaps(): void {
  const now = Date.now();
  for (const [key, item] of pendingAuths.entries()) {
    if (item.expiresAt <= now) pendingAuths.delete(key);
  }
  for (const [key, item] of exchangeCodes.entries()) {
    if (item.expiresAt <= now) exchangeCodes.delete(key);
  }
  if (pendingAuths.size > MAX_PENDING_AUTHS) {
    const oldestKey = pendingAuths.keys().next().value;
    if (oldestKey) pendingAuths.delete(oldestKey);
  }
  if (exchangeCodes.size > MAX_EXCHANGE_CODES) {
    const oldestKey = exchangeCodes.keys().next().value;
    if (oldestKey) exchangeCodes.delete(oldestKey);
  }
}

export async function discoverOidcProvider(
  issuerUrl: string,
  options: { bypassCache?: boolean } = {}
): Promise<OidcDiscoveryDocument> {
  const normalized = normalizeIssuerUrl(issuerUrl);
  if (!isSafeOidcUrl(normalized, false)) {
    throw new Error('Ungültige OIDC Issuer-URL (erforderlich: gültige HTTPS-Adresse)');
  }

  if (!options.bypassCache) {
    const cached = discoveryCache.get(normalized);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.doc;
    }
  }

  const discoveryUrl = buildDiscoveryUrl(normalized);
  await assertSafeResolvedUrl(discoveryUrl, { allowLoopback: allowInsecureOidc() });
  let res: globalThis.Response;
  try {
    res = await fetch(discoveryUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });
  } catch (err) {
    throw new Error(
      `OIDC-Discovery unter ${discoveryUrl} nicht erreichbar: ${err instanceof Error ? err.message : 'Netzwerkfehler'}`
    );
  }

  if (!res.ok) {
    throw new Error(`OIDC-Discovery fehlgeschlagen (HTTP ${res.status}) unter ${discoveryUrl}`);
  }

  let data: unknown;
  try {
    data = await res.json();
  } catch {
    throw new Error('OIDC-Discovery lieferte kein gültiges JSON-Dokument');
  }

  if (!data || typeof data !== 'object') {
    throw new Error('Ungültiges OIDC-Discovery-Dokument');
  }

  const raw = data as Record<string, unknown>;
  const issuer = typeof raw.issuer === 'string' ? raw.issuer.trim() : '';
  const authorization_endpoint =
    typeof raw.authorization_endpoint === 'string' ? raw.authorization_endpoint.trim() : '';
  const token_endpoint = typeof raw.token_endpoint === 'string' ? raw.token_endpoint.trim() : '';
  const jwks_uri = typeof raw.jwks_uri === 'string' ? raw.jwks_uri.trim() : '';
  const userinfo_endpoint =
    typeof raw.userinfo_endpoint === 'string' && raw.userinfo_endpoint.trim()
      ? raw.userinfo_endpoint.trim()
      : undefined;
  const end_session_endpoint =
    typeof raw.end_session_endpoint === 'string' && raw.end_session_endpoint.trim()
      ? raw.end_session_endpoint.trim()
      : undefined;

  if (!issuer || !authorization_endpoint || !token_endpoint || !jwks_uri) {
    throw new Error(
      'OIDC-Discovery-Dokument unvollständig (issuer, authorization_endpoint, token_endpoint und jwks_uri erforderlich)'
    );
  }

  if (
    !isSafeOidcUrl(authorization_endpoint, false) ||
    !isSafeOidcUrl(token_endpoint, false) ||
    !isSafeOidcUrl(jwks_uri, false) ||
    (userinfo_endpoint && !isSafeOidcUrl(userinfo_endpoint, false))
  ) {
    throw new Error('OIDC-Discovery enthält unzulässige oder unsichere Endpunkt-URLs');
  }

  const doc: OidcDiscoveryDocument = {
    issuer,
    authorization_endpoint,
    token_endpoint,
    userinfo_endpoint,
    jwks_uri,
    end_session_endpoint,
    scopes_supported: Array.isArray(raw.scopes_supported)
      ? raw.scopes_supported.map(String)
      : undefined,
    code_challenge_methods_supported: Array.isArray(raw.code_challenge_methods_supported)
      ? raw.code_challenge_methods_supported.map(String)
      : undefined,
    id_token_signing_alg_values_supported: Array.isArray(raw.id_token_signing_alg_values_supported)
      ? raw.id_token_signing_alg_values_supported.map(String)
      : undefined,
    token_endpoint_auth_methods_supported: Array.isArray(raw.token_endpoint_auth_methods_supported)
      ? raw.token_endpoint_auth_methods_supported.map(String)
      : undefined,
  };

  discoveryCache.set(normalized, { doc, expiresAt: Date.now() + DISCOVERY_TTL_MS });
  return doc;
}

async function fetchJwks(jwksUri: string, forceRefresh = false): Promise<JwkKey[]> {
  if (!isSafeOidcUrl(jwksUri, false)) {
    throw new Error('Unsichere JWKS-URI');
  }
  if (!forceRefresh) {
    const cached = jwksCache.get(jwksUri);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.keys;
    }
  }

  await assertSafeResolvedUrl(jwksUri, { allowLoopback: allowInsecureOidc() });
  let res: globalThis.Response;
  try {
    res = await fetch(jwksUri, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });
  } catch (err) {
    throw new Error(
      `JWKS-Schlüssel konnten nicht abgerufen werden: ${err instanceof Error ? err.message : 'Netzwerkfehler'}`
    );
  }

  if (!res.ok) {
    throw new Error(`JWKS-Abruf fehlgeschlagen (HTTP ${res.status})`);
  }

  const body = (await res.json()) as { keys?: unknown };
  if (!body || !Array.isArray(body.keys)) {
    throw new Error('Ungültige JWKS-Antwort des Identity Providers');
  }

  const keys = body.keys.filter((k): k is JwkKey => Boolean(k && typeof k === 'object'));
  jwksCache.set(jwksUri, { keys, expiresAt: Date.now() + JWKS_TTL_MS });
  return keys;
}

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_ID_TOKEN_LENGTH = 65_536;

type MlDsaAlg = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

const ML_DSA_VERIFIERS: Record<MlDsaAlg, typeof ml_dsa65> = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
};

export const POST_QUANTUM_JWT_ALGS: readonly MlDsaAlg[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

export const SUPPORTED_JWT_ALGS = new Set<string>([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
  ...POST_QUANTUM_JWT_ALGS,
]);

function isMlDsaAlg(alg: string): alg is MlDsaAlg {
  return alg === 'ML-DSA-44' || alg === 'ML-DSA-65' || alg === 'ML-DSA-87';
}

function decodeStrictBase64Url(input: string): Uint8Array | null {
  if (!input || !BASE64URL_RE.test(input) || input.length % 4 === 1) {
    return null;
  }
  const buf = base64UrlToBuffer(input);
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function isJwkCompatibleWithAlg(jwk: JwkKey, alg: string): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    return false;
  }
  if (jwk.key_ops !== undefined) {
    if (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify')) {
      return false;
    }
  }
  if (jwk.alg !== undefined && jwk.alg !== alg) {
    return false;
  }

  if (isMlDsaAlg(alg)) {
    // RFC 9964 (JOSE ML-DSA): kty MUST be "AKP", alg MUST match the exact ML-DSA parameter set,
    // and public key bytes MUST be carried in the base64url-encoded "pub" member.
    return (
      jwk.kty === 'AKP' &&
      jwk.alg === alg &&
      typeof jwk.pub === 'string' &&
      jwk.pub.length > 0
    );
  }

  switch (alg) {
    case 'RS256':
    case 'RS384':
    case 'RS512':
    case 'PS256':
    case 'PS384':
    case 'PS512':
      return jwk.kty === 'RSA';
    case 'ES256':
      return jwk.kty === 'EC' && (!jwk.crv || jwk.crv === 'P-256');
    case 'ES384':
      return jwk.kty === 'EC' && (!jwk.crv || jwk.crv === 'P-384');
    case 'ES512':
      return jwk.kty === 'EC' && (!jwk.crv || jwk.crv === 'P-521');
    case 'EdDSA':
      return jwk.kty === 'OKP';
    default:
      return false;
  }
}

function selectJwk(keys: JwkKey[], kid?: string, alg?: string): JwkKey | null {
  const candidates = alg
    ? keys.filter((k) => isJwkCompatibleWithAlg(k, alg))
    : keys.filter((k) => !k.use || k.use === 'sig');

  if (kid) {
    const exact = candidates.find((k) => k.kid === kid);
    if (exact) return exact;
    return null;
  }
  if (alg) {
    const exactAlg = candidates.filter((k) => k.alg === alg);
    if (exactAlg.length === 1) return exactAlg[0];
  }
  if (candidates.length === 1) return candidates[0];
  return null;
}

function verifyMlDsaSignatureWithJwk(
  alg: MlDsaAlg,
  signingInput: Buffer,
  signature: Uint8Array,
  jwk: JwkKey
): boolean {
  if (!isJwkCompatibleWithAlg(jwk, alg) || typeof jwk.pub !== 'string') {
    return false;
  }
  const publicKey = decodeStrictBase64Url(jwk.pub);
  if (!publicKey) {
    return false;
  }
  const verifier = ML_DSA_VERIFIERS[alg];
  if (
    publicKey.length !== verifier.lengths.publicKey ||
    signature.length !== verifier.lengths.signature
  ) {
    return false;
  }
  const message = new Uint8Array(
    signingInput.buffer,
    signingInput.byteOffset,
    signingInput.byteLength
  );
  // RFC 9964 mandates pure FIPS 204 ML-DSA with an empty context string (ctx = "")
  return verifier.verify(signature, message, publicKey);
}

function verifyJwtSignatureWithJwk(
  alg: string,
  signingInput: Buffer,
  signature: Uint8Array,
  jwk: JwkKey
): boolean {
  if (!isJwkCompatibleWithAlg(jwk, alg)) {
    return false;
  }

  if (isMlDsaAlg(alg)) {
    return verifyMlDsaSignatureWithJwk(alg, signingInput, signature, jwk);
  }

  const publicKey = crypto.createPublicKey({
    key: jwk as crypto.JsonWebKey,
    format: 'jwk',
  });
  const sigBuf = Buffer.from(signature.buffer, signature.byteOffset, signature.byteLength);

  switch (alg) {
    case 'RS256':
      return crypto.verify('sha256', signingInput, publicKey, sigBuf);
    case 'RS384':
      return crypto.verify('sha384', signingInput, publicKey, sigBuf);
    case 'RS512':
      return crypto.verify('sha512', signingInput, publicKey, sigBuf);
    case 'PS256':
      return crypto.verify(
        'sha256',
        signingInput,
        { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 },
        sigBuf
      );
    case 'PS384':
      return crypto.verify(
        'sha384',
        signingInput,
        { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 },
        sigBuf
      );
    case 'PS512':
      return crypto.verify(
        'sha512',
        signingInput,
        { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 },
        sigBuf
      );
    case 'ES256':
      return crypto.verify('sha256', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
    case 'ES384':
      return crypto.verify('sha384', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
    case 'ES512':
      return crypto.verify('sha512', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
    case 'EdDSA':
      return crypto.verify(null, signingInput, publicKey, sigBuf);
    default:
      return false;
  }
}

export async function verifyIdToken(
  idToken: string,
  params: {
    jwksUri: string;
    expectedIssuer: string;
    expectedAudience: string;
    expectedNonce: string;
  }
): Promise<Record<string, unknown>> {
  if (!idToken || idToken.length > MAX_ID_TOKEN_LENGTH) {
    throw new Error('Ungültige ID-Token-Größe');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Ungültiges ID-Token-Format');
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header: { alg?: string; kid?: string; typ?: string };
  let payload: Record<string, unknown>;
  try {
    const headerBytes = decodeStrictBase64Url(headerB64);
    const payloadBytes = decodeStrictBase64Url(payloadB64);
    if (!headerBytes || !payloadBytes) {
      throw new Error('Ungültige Base64URL-Kodierung');
    }
    const parsedHeader = JSON.parse(Buffer.from(headerBytes).toString('utf8')) as unknown;
    const parsedPayload = JSON.parse(Buffer.from(payloadBytes).toString('utf8')) as unknown;
    if (
      !parsedHeader ||
      typeof parsedHeader !== 'object' ||
      Array.isArray(parsedHeader) ||
      !parsedPayload ||
      typeof parsedPayload !== 'object' ||
      Array.isArray(parsedPayload)
    ) {
      throw new Error('Ungültiges JSON-Objekt');
    }
    header = parsedHeader as { alg?: string; kid?: string; typ?: string };
    payload = parsedPayload as Record<string, unknown>;
  } catch {
    throw new Error('ID-Token konnte nicht dekodiert werden');
  }

  const alg = typeof header.alg === 'string' ? header.alg : '';
  if (!SUPPORTED_JWT_ALGS.has(alg)) {
    throw new Error(`Nicht unterstützter ID-Token-Signaturalgorithmus: ${alg || 'unbekannt'}`);
  }

  const signature = decodeStrictBase64Url(sigB64);
  if (!signature || signature.length === 0) {
    throw new Error('Ungültige Signaturkodierung im OIDC ID-Token');
  }
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');

  let keys = await fetchJwks(params.jwksUri, false);
  let jwk = selectJwk(keys, header.kid, alg);
  if (!jwk) {
    // Key might have rotated; refresh JWKS once
    keys = await fetchJwks(params.jwksUri, true);
    jwk = selectJwk(keys, header.kid, alg);
  }
  if (!jwk) {
    throw new Error('Kein passender Signaturschlüssel (JWKS) für das ID-Token gefunden');
  }

  let validSig = false;
  try {
    validSig = verifyJwtSignatureWithJwk(alg, signingInput, signature, jwk);
  } catch {
    validSig = false;
  }
  if (!validSig) {
    throw new Error('Kryptografische Signatur des OIDC ID-Tokens ist ungültig');
  }

  // Validate standard OIDC claims
  const iss = typeof payload.iss === 'string' ? payload.iss : '';
  if (normalizeIssuerCompare(iss) !== normalizeIssuerCompare(params.expectedIssuer)) {
    throw new Error('OIDC Issuer (iss) im ID-Token stimmt nicht mit der Konfiguration überein');
  }

  const aud = payload.aud;
  const audMatches =
    typeof aud === 'string'
      ? aud === params.expectedAudience
      : Array.isArray(aud) && aud.map(String).includes(params.expectedAudience);
  if (!audMatches) {
    throw new Error('OIDC Audience (aud) im ID-Token stimmt nicht mit der Client ID überein');
  }
  if (Array.isArray(aud) && aud.length > 1) {
    const azp = typeof payload.azp === 'string' ? payload.azp : '';
    if (azp !== params.expectedAudience) {
      throw new Error('OIDC Authorized Party (azp) im ID-Token stimmt nicht mit der Client ID überein');
    }
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const exp = typeof payload.exp === 'number' ? payload.exp : 0;
  if (!exp || nowSec > exp + CLOCK_SKEW_SEC) {
    throw new Error('OIDC ID-Token ist abgelaufen');
  }

  if (typeof payload.nbf === 'number' && nowSec + CLOCK_SKEW_SEC < payload.nbf) {
    throw new Error('OIDC ID-Token ist noch nicht gültig');
  }

  const nonce = typeof payload.nonce === 'string' ? payload.nonce : '';
  if (!nonce || !timingSafeStringEqual(nonce, params.expectedNonce)) {
    throw new Error('OIDC Nonce-Prüfung fehlgeschlagen (möglicher Replay-Angriff)');
  }

  const sub = typeof payload.sub === 'string' ? payload.sub.trim() : '';
  if (!sub) {
    throw new Error('OIDC ID-Token enthält keinen Benutzer-Identifier (sub)');
  }

  return payload;
}

function getNestedClaim(claims: Record<string, unknown>, pathExpr: string): unknown {
  if (!pathExpr) return undefined;
  if (pathExpr in claims) return claims[pathExpr];
  if (!pathExpr.includes('.')) return undefined;
  const segments = pathExpr.split('.').filter(Boolean);
  let current: unknown = claims;
  for (const seg of segments) {
    if (!current || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[seg];
  }
  return current;
}

function extractGroupsFromClaims(claims: Record<string, unknown>, groupClaimName: string): string[] {
  const claimPath = groupClaimName.trim() || 'groups';
  const raw = getNestedClaim(claims, claimPath);
  if (Array.isArray(raw)) {
    return Array.from(
      new Set(
        raw
          .map((item) => {
            if (typeof item === 'string') return item.trim();
            if (item && typeof item === 'object' && 'name' in item) {
              return String((item as { name?: unknown }).name || '').trim();
            }
            return '';
          })
          .filter(Boolean)
      )
    );
  }
  if (typeof raw === 'string' && raw.trim()) {
    return Array.from(
      new Set(
        raw
          .split(/[,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      )
    );
  }
  return [];
}

export async function startOidcAuthorization(
  config: Omit<SsoConfig, 'oidcClientSecretEnc'>,
  redirectUri: string
): Promise<{ authorizationUrl: string; state: string; issuer: string }> {
  if (!config.enabled) {
    throw new Error('Single Sign-On ist derzeit deaktiviert');
  }
  if (!config.issuerUrl.trim()) {
    throw new Error('Keine OIDC Issuer / Discovery URL konfiguriert');
  }
  if (!config.clientId.trim()) {
    throw new Error('Keine OIDC Client ID konfiguriert');
  }

  const discovery = await discoverOidcProvider(config.issuerUrl);
  pruneExpiredMaps();

  const state = crypto.randomBytes(32).toString('base64url');
  const nonce = crypto.randomBytes(32).toString('base64url');
  const codeVerifier = crypto.randomBytes(48).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');

  const scopeParts = config.scopes
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (!scopeParts.includes('openid')) {
    scopeParts.unshift('openid');
  }

  const now = Date.now();
  pendingAuths.set(state, {
    state,
    nonce,
    codeVerifier,
    redirectUri,
    issuerUrl: config.issuerUrl,
    clientId: config.clientId.trim(),
    discovery,
    createdAt: now,
    expiresAt: now + PENDING_AUTH_TTL_MS,
  });

  const authUrl = new URL(discovery.authorization_endpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', config.clientId.trim());
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('scope', scopeParts.join(' '));
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', nonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  return {
    authorizationUrl: authUrl.toString(),
    state,
    issuer: discovery.issuer,
  };
}

export async function completeOidcCallback(params: {
  code: string;
  state: string;
  config: Omit<SsoConfig, 'oidcClientSecretEnc'>;
  clientSecret: string | null;
}): Promise<VerifiedOidcIdentity> {
  pruneExpiredMaps();
  const pending = pendingAuths.get(params.state);
  if (!pending) {
    throw new Error('Ungültige oder bereits verwendete OIDC-Anmeldesitzung (state)');
  }
  // Consume immediately (single-use)
  pendingAuths.delete(params.state);

  if (pending.expiresAt <= Date.now()) {
    throw new Error('Die OIDC-Anmeldesitzung ist abgelaufen. Bitte starten Sie die Anmeldung erneut.');
  }

  const form = new URLSearchParams();
  form.set('grant_type', 'authorization_code');
  form.set('code', params.code);
  form.set('redirect_uri', pending.redirectUri);
  form.set('code_verifier', pending.codeVerifier);

  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
  };

  const authMethods = pending.discovery.token_endpoint_auth_methods_supported || [];
  const preferBasic =
    Boolean(params.clientSecret) &&
    authMethods.includes('client_secret_basic') &&
    !authMethods.includes('client_secret_post');

  if (params.clientSecret && preferBasic) {
    const basic = Buffer.from(
      `${encodeURIComponent(pending.clientId)}:${encodeURIComponent(params.clientSecret)}`,
      'utf8'
    ).toString('base64');
    headers.Authorization = `Basic ${basic}`;
  } else {
    form.set('client_id', pending.clientId);
    if (params.clientSecret) {
      form.set('client_secret', params.clientSecret);
    }
  }

  await assertSafeResolvedUrl(pending.discovery.token_endpoint, { allowLoopback: allowInsecureOidc() });
  let tokenRes: globalThis.Response;
  try {
    tokenRes = await fetch(pending.discovery.token_endpoint, {
      method: 'POST',
      headers,
      body: form.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
  } catch (err) {
    throw new Error(
      `OIDC Token-Austausch fehlgeschlagen: ${err instanceof Error ? err.message : 'Netzwerkfehler'}`
    );
  }

  let tokenBody: Record<string, unknown>;
  try {
    tokenBody = (await tokenRes.json()) as Record<string, unknown>;
  } catch {
    throw new Error(`OIDC Token-Endpunkt lieferte eine ungültige Antwort (HTTP ${tokenRes.status})`);
  }

  if (!tokenRes.ok) {
    const errCode = typeof tokenBody.error === 'string' ? tokenBody.error : `HTTP ${tokenRes.status}`;
    const errDesc =
      typeof tokenBody.error_description === 'string' ? `: ${tokenBody.error_description}` : '';
    throw new Error(`OIDC Token-Austausch abgelehnt (${errCode}${errDesc})`);
  }

  const idToken = typeof tokenBody.id_token === 'string' ? tokenBody.id_token.trim() : '';
  if (!idToken) {
    throw new Error('OIDC-Anbieter hat kein id_token zurückgegeben (Scope "openid" erforderlich)');
  }

  const idClaims = await verifyIdToken(idToken, {
    jwksUri: pending.discovery.jwks_uri,
    expectedIssuer: pending.discovery.issuer,
    expectedAudience: pending.clientId,
    expectedNonce: pending.nonce,
  });

  // Optionally query UserInfo endpoint for additional claims (e.g. groups, email, name)
  let userInfoClaims: Record<string, unknown> = {};
  const accessToken = typeof tokenBody.access_token === 'string' ? tokenBody.access_token.trim() : '';
  if (pending.discovery.userinfo_endpoint && accessToken) {
    try {
      await assertSafeResolvedUrl(pending.discovery.userinfo_endpoint, { allowLoopback: allowInsecureOidc() });
      const uiRes = await fetch(pending.discovery.userinfo_endpoint, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: 'application/json',
        },
        redirect: 'error',
        signal: AbortSignal.timeout(6000),
      });
      if (uiRes.ok) {
        const uiJson = (await uiRes.json()) as Record<string, unknown>;
        if (uiJson && typeof uiJson === 'object') {
          if (typeof uiJson.sub === 'string' && uiJson.sub !== String(idClaims.sub)) {
            throw new Error('OIDC UserInfo-Subjekt stimmt nicht mit dem ID-Token überein');
          }
          userInfoClaims = uiJson;
        }
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('UserInfo-Subjekt')) {
        throw err;
      }
      // Non-fatal: continue with verified ID-Token claims
    }
  }

  const mergedClaims: Record<string, unknown> = { ...userInfoClaims, ...idClaims };
  const sub = String(idClaims.sub).trim();
  const preferredUsername =
    typeof mergedClaims.preferred_username === 'string' && mergedClaims.preferred_username.trim()
      ? mergedClaims.preferred_username.trim()
      : typeof mergedClaims.nickname === 'string' && mergedClaims.nickname.trim()
        ? mergedClaims.nickname.trim()
        : undefined;

  let email =
    typeof mergedClaims.email === 'string' && mergedClaims.email.trim()
      ? mergedClaims.email.trim().toLowerCase()
      : '';
  if (!email && preferredUsername && preferredUsername.includes('@')) {
    email = preferredUsername.toLowerCase();
  }
  if (!email) {
    throw new Error(
      'Der OIDC-Anbieter hat keine E-Mail-Adresse (Claim "email") übermittelt. Bitte prüfen Sie den Scope "email".'
    );
  }

  const fullNameFromParts = [mergedClaims.given_name, mergedClaims.family_name]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => v.trim())
    .join(' ');
  const displayName =
    (typeof mergedClaims.name === 'string' && mergedClaims.name.trim()) ||
    fullNameFromParts ||
    preferredUsername ||
    email.split('@')[0];

  const groupsFromId = extractGroupsFromClaims(idClaims, params.config.groupClaim);
  const groupsFromUi = extractGroupsFromClaims(userInfoClaims, params.config.groupClaim);
  const groups = Array.from(new Set([...groupsFromId, ...groupsFromUi]));

  const emailVerified =
    typeof idClaims.email_verified === 'boolean'
      ? idClaims.email_verified
      : typeof userInfoClaims.email_verified === 'boolean'
        ? userInfoClaims.email_verified
        : undefined;

  return {
    issuer: pending.discovery.issuer,
    sub,
    subject: `${normalizeIssuerCompare(pending.discovery.issuer)}|${sub}`,
    email,
    emailVerified,
    displayName,
    preferredUsername,
    groups,
  };
}

export function createSsoExchangeCode(token: string, userId: string, provisioned: boolean): string {
  pruneExpiredMaps();
  const code = crypto.randomBytes(32).toString('base64url');
  exchangeCodes.set(code, {
    token,
    userId,
    provisioned,
    expiresAt: Date.now() + EXCHANGE_CODE_TTL_MS,
  });
  return code;
}

export function consumeSsoExchangeCode(
  code: string
): { token: string; userId: string; provisioned: boolean } | null {
  pruneExpiredMaps();
  const entry = exchangeCodes.get(code);
  if (!entry) return null;
  exchangeCodes.delete(code);
  if (entry.expiresAt <= Date.now()) return null;
  return {
    token: entry.token,
    userId: entry.userId,
    provisioned: entry.provisioned,
  };
}

export function clearOidcCaches(): void {
  discoveryCache.clear();
  jwksCache.clear();
}
