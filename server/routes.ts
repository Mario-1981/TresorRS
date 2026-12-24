import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import { hasPersistentEncryptionKey } from './crypto.ts';
import {
  addKdbxAttachment,
  applyShareRevokeRotations,
  buildKdbxPreviewItems,
  buildShareRevokePlanEntries,
  clearKdbxEntryHistory,
  cloneKdbxEntriesIntoTarget,
  createKdbxFolder,
  deleteKdbxEntry,
  deleteKdbxEntryHistoryItem,
  deleteKdbxFolder,
  deleteKdbxRecycledFolder,
  emptyKdbxRecycleBin,
  extractExternalKdbxSummary,
  extractVaultData,
  generatePasskeyCredential,
  generateSshEd25519Keypair,
  importExternalKdbxIntoTarget,
  importNormalizedEntriesIntoTarget,
  isAttachmentAllowedByShareFields,
  openExternalKdbxBuffer,
  openKdbxBuffer,
  readKdbxAttachmentBytes,
  removeKdbxAttachment,
  renameKdbxFolder,
  resolveKdbxShareSource,
  restoreKdbxEntry,
  restoreKdbxEntryHistory,
  restoreKdbxFolder,
  sanitizeAttachmentName,
  serializeKdbx,
  updateKdbxFolder,
  upsertKdbxEntry,
  validateKdbx4Magic,
  validateKdbxAnyMagic,
  type AttachmentUploadInput,
  type SshKeyUpsertInput,
} from './kdbx.ts';
import {
  buildDuplicateKey,
  MAX_IMPORT_KDBX_BYTES,
  MAX_IMPORT_KEYFILE_BYTES,
  MAX_IMPORT_TEXT_BYTES,
  parseTextImportFile,
} from './importer.ts';
import {
  completeOidcCallback,
  consumeSsoExchangeCode,
  createSsoExchangeCode,
  discoverOidcProvider,
  isSafeOidcUrl,
  POST_QUANTUM_JWT_ALGS,
  startOidcAuthorization,
  SUPPORTED_JWT_ALGS,
} from './oidc.ts';
import { evaluateLoginPasswordPolicy } from './passwordPolicy.ts';
import { getClientIp, getSafePublicBaseUrl, SlidingWindowRateLimiter } from './security.ts';
import { store } from './store.ts';
import {
  normalizeShareFieldOptions,
  type ImportDuplicateMode,
  type ImportFolderMode,
  type ImportFormatHint,
  type IncomingShareDto,
  type RevokeShareEntryRotationInput,
  type RevokeSharePlanDto,
  type RevokeShareResultDto,
  type UserRecord,
  type VaultAutoTypeDto,
  type VaultCustomField,
  type VaultImportPreviewDto,
  type VaultImportPreviewItemDto,
  type VaultImportResultDto,
  type VaultPasskeyDto,
} from './types.ts';

const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5 MB max per attachment
const SESSION_COOKIE_NAME = 'tresor_session';

// Credential-stuffing & brute-force rate limiters
const loginIpLimiter = new SlidingWindowRateLimiter({ maxHits: 30, windowMs: 15 * 60 * 1000 });
const loginAccountFailLimiter = new SlidingWindowRateLimiter({ maxHits: 10, windowMs: 15 * 60 * 1000 });
const authActionIpLimiter = new SlidingWindowRateLimiter({ maxHits: 25, windowMs: 15 * 60 * 1000 });

interface AuthedRequest extends Request {
  authUser?: UserRecord;
  authToken?: string;
  authSessionExpiresAt?: number;
}

function withLockedVault(
  handler: (req: AuthedRequest, res: Response) => Promise<void>
): (req: AuthedRequest, res: Response, next: NextFunction) => void {
  return (req, res, next) => {
    const userId = req.authUser?.id;
    if (!userId) {
      res.status(401).json({ error: 'Nicht angemeldet' });
      return;
    }
    store.withUserVaultLock(userId, () => handler(req, res)).catch(next);
  };
}

function getBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice(7).trim();
  return token || null;
}

function parseCookies(req: Request): Record<string, string> {
  const raw = req.headers.cookie;
  if (!raw || typeof raw !== 'string') return {};
  const result: Record<string, string> = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function isSecureRequest(req: Request): boolean {
  const proto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim().toLowerCase();
  if (proto === 'https' || req.secure) return true;
  const envUrl = process.env.APP_URL?.trim();
  if (envUrl && envUrl.startsWith('https://') && !envUrl.includes('MY_APP_URL')) {
    return true;
  }
  return false;
}

function setSessionCookie(req: Request, res: Response, token: string, expiresAt: number): void {
  const maxAgeSec = Math.max(60, Math.floor((expiresAt - Date.now()) / 1000));
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAgeSec}`,
    'HttpOnly',
  ];
  if (isSecureRequest(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'Max-Age=0', 'HttpOnly'];
  if (isSecureRequest(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function verifyCookieCsrf(req: Request): boolean {
  const xrw = String(req.headers['x-requested-with'] || '').trim();
  if (xrw !== 'TresorRS' && xrw !== 'XMLHttpRequest') {
    return false;
  }
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const allowedHosts = new Set<string>();
      const forwardedHost = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim().toLowerCase();
      if (forwardedHost) allowedHosts.add(forwardedHost);
      const reqHost = req.get('host')?.trim().toLowerCase();
      if (reqHost) allowedHosts.add(reqHost);
      const envUrl = process.env.APP_URL?.trim();
      if (envUrl && (envUrl.startsWith('https://') || envUrl.startsWith('http://')) && !envUrl.includes('MY_APP_URL')) {
        try {
          allowedHosts.add(new URL(envUrl).host.toLowerCase());
        } catch {
          // ignore malformed APP_URL
        }
      }
      if (allowedHosts.size > 0 && !allowedHosts.has(originHost)) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    const bearer = getBearerToken(req);
    const cookieToken = parseCookies(req)[SESSION_COOKIE_NAME] || null;
    const token = bearer || cookieToken;
    const authViaCookie = !bearer && Boolean(cookieToken);

    if (!token) {
      res.status(401).json({ error: 'Nicht angemeldet' });
      return;
    }

    if (authViaCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase())) {
      if (!verifyCookieCsrf(req)) {
        res.status(403).json({ error: 'Ungültige Anfrageherkunft (CSRF-Schutz)' });
        return;
      }
    }

    const found = await store.getSession(token);
    if (!found) {
      if (authViaCookie) {
        clearSessionCookie(req, res);
      }
      res.status(401).json({ error: 'Sitzung abgelaufen oder ungültig' });
      return;
    }

    if (found.renewed) {
      setSessionCookie(req, res, token, found.session.expiresAt);
    }

    req.authUser = found.user;
    req.authToken = token;
    req.authSessionExpiresAt = found.session.expiresAt;
    next();
  } catch (err) {
    next(err);
  }
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser || req.authUser.role !== 'admin') {
    res.status(403).json({ error: 'Administratorrechte erforderlich' });
    return;
  }
  next();
}

function getPublicBaseUrl(req: Request): string {
  return getSafePublicBaseUrl(req);
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForInlineScript(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function renderOidcCallbackHtml(
  params: { ok: true; exchangeCode: string } | { ok: false; error: string },
  nonce: string
): string {
  const payload = params.ok
    ? { type: 'TRESOR_OIDC_SUCCESS', code: params.exchangeCode }
    : { type: 'TRESOR_OIDC_ERROR', error: params.error };
  const fallbackHref = params.ok
    ? `/?sso_code=${encodeURIComponent(params.exchangeCode)}`
    : `/?sso_error=${encodeURIComponent(params.error)}`;
  const heading = params.ok ? 'Anmeldung erfolgreich' : 'SSO-Anmeldung fehlgeschlagen';
  const bodyText = params.ok
    ? 'Sie werden automatisch zu TresorRS weitergeleitet…'
    : params.error;

  return `<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>TresorRS — ${escapeHtml(heading)}</title>
  <style nonce="${escapeHtml(nonce)}">
    body { font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }
    .card { max-width: 420px; width: 100%; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 24px; }
    h1 { font-size: 16px; margin: 0 0 8px 0; }
    p { font-size: 13px; color: #475569; line-height: 1.5; margin: 0 0 16px 0; word-break: break-word; }
    a { display: inline-block; font-size: 13px; font-weight: 600; color: #1d4ed8; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(bodyText)}</p>
    <a href="${escapeHtml(fallbackHref)}">Weiter zu TresorRS</a>
  </div>
  <script nonce="${escapeHtml(nonce)}">
    (function () {
      var msg = ${safeJsonForInlineScript(payload)};
      var fallbackUrl = ${safeJsonForInlineScript(fallbackHref)};
      try {
        if (window.opener && !window.opener.closed) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
          return;
        }
      } catch (e) {
        // Fallback to full-page redirect below
      }
      window.location.replace(fallbackUrl);
    })();
  </script>
</body>
</html>`;
}

function sanitizeEntryUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (/^(javascript|data|vbscript):/i.test(trimmed)) {
    return '';
  }
  return trimmed;
}

async function readUserVaultPayload(user: UserRecord) {
  const bytes = await store.readVaultBytes(user.id);
  const kdbxPassword = store.getUserKdbxPassword(user.id);
  const db = await openKdbxBuffer(bytes, kdbxPassword);
  return extractVaultData(db, bytes.byteLength, user.vaultUpdatedAt, user.vaultEtag);
}

function parseCustomFieldsInput(raw: unknown): VaultCustomField[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((cf: unknown) => cf && typeof cf === 'object')
    .map((cf: { key?: unknown; value?: unknown; protected?: unknown }) => ({
      key: String(cf.key || ''),
      value: String(cf.value || ''),
      protected: Boolean(cf.protected),
    }));
}

function parsePasskeyInput(raw: unknown): VaultPasskeyDto | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;
  if (typeof raw !== 'object') return undefined;
  const p = raw as Record<string, unknown>;
  if (!p.enabled) return null;
  return {
    enabled: true,
    relyingParty: String(p.relyingParty || '').trim(),
    username: String(p.username || '').trim(),
    credentialId: String(p.credentialId || '').trim(),
    userHandle: String(p.userHandle || '').trim(),
    privateKeyPem: String(p.privateKeyPem || '').trim(),
    origin: p.origin ? String(p.origin).trim() : undefined,
    backupEligible: p.backupEligible !== false,
    backupState: p.backupState !== false,
  };
}

function parseSshKeyInput(raw: unknown): SshKeyUpsertInput | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;
  if (typeof raw !== 'object') return undefined;
  const s = raw as Record<string, unknown>;
  if (!s.enabled) return null;
  return {
    enabled: true,
    attachmentName: s.attachmentName ? String(s.attachmentName) : 'id_ed25519',
    privateKeyPem: typeof s.privateKeyPem === 'string' ? s.privateKeyPem : undefined,
    publicKey: typeof s.publicKey === 'string' ? s.publicKey : undefined,
    addAtOpen: s.addAtOpen !== false,
    removeAtClose: s.removeAtClose !== false,
    confirmUse: Boolean(s.confirmUse),
  };
}

function parseAutoTypeInput(raw: unknown): VaultAutoTypeDto | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const a = raw as Record<string, unknown>;
  const items = Array.isArray(a.items)
    ? a.items
        .filter((it: unknown) => it && typeof it === 'object')
        .map((it: { window?: unknown; keystrokeSequence?: unknown }) => ({
          window: String(it.window || ''),
          keystrokeSequence: String(it.keystrokeSequence || ''),
        }))
    : [];
  return {
    enabled: a.enabled !== false,
    defaultSequence: typeof a.defaultSequence === 'string' ? a.defaultSequence : '',
    items,
  };
}

function parseNewAttachmentsInput(raw: unknown): AttachmentUploadInput[] {
  if (!Array.isArray(raw)) return [];
  const list: AttachmentUploadInput[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as { name?: unknown; contentBase64?: unknown; protected?: unknown };
    const name = sanitizeAttachmentName(String(obj.name || 'anhang.bin'));
    const b64 = String(obj.contentBase64 || '').trim();
    if (!b64) continue;
    const buf = Buffer.from(b64, 'base64');
    if (buf.byteLength > MAX_ATTACHMENT_BYTES) {
      throw new Error(`Anhang "${name}" überschreitet das Limit von 5 MB`);
    }
    list.push({
      name,
      bytes: new Uint8Array(buf),
      protected: Boolean(obj.protected),
    });
  }
  return list;
}

export function createApiRouter(): express.Router {
  const router = express.Router();

  // --- Healthcheck (Docker / Kubernetes / Loadbalancer) ---
  router.get('/health', (_req: Request, res: Response) => {
    res.status(200).json({ status: 'ok', service: 'tresor-rs' });
  });

  // --- Auth & Bootstrap ---
  router.get('/auth/status', (_req: Request, res: Response) => {
    const sso = store.getSsoConfig();
    const ssoConfigured = Boolean(sso.issuerUrl.trim() && sso.clientId.trim());
    res.json({
      needsBootstrap: store.needsBootstrap(),
      persistenceConfigured: hasPersistentEncryptionKey(),
      sso: {
        enabled: sso.enabled && ssoConfigured,
        configured: ssoConfigured,
        protocol: 'oidc',
        providerName: sso.providerName || 'OpenID Connect SSO',
        allowLocalFallback: sso.enabled && ssoConfigured ? sso.allowLocalFallback : true,
      },
    });
  });

  router.post('/auth/bootstrap', async (req: Request, res: Response) => {
    try {
      const ipLimit = authActionIpLimiter.record(`bootstrap:${getClientIp(req)}`);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
        res.status(429).json({ error: 'Zu viele Anfragen. Bitte später erneut versuchen.' });
        return;
      }
      if (!store.needsBootstrap()) {
        res.status(409).json({ error: 'Administrator-Konto wurde bereits eingerichtet' });
        return;
      }
      const { username, email, displayName, password, seedDemoData, vaultPolicy, initialGroups, ssoConfig } =
        req.body ?? {};

      if (ssoConfig?.issuerUrl && !isSafeOidcUrl(String(ssoConfig.issuerUrl), true)) {
        res.status(400).json({ error: 'SSO Issuer-URL muss eine gültige HTTPS-Adresse sein' });
        return;
      }

      const admin = await store.bootstrapAdmin({
        username: String(username || 'admin'),
        email: String(email || 'admin@tresor.local'),
        displayName: String(displayName || 'Administrator'),
        password: String(password || ''),
        seedDemoData: seedDemoData === true,
        vaultPolicy: vaultPolicy && typeof vaultPolicy === 'object' ? vaultPolicy : undefined,
        initialGroups: Array.isArray(initialGroups) ? initialGroups : undefined,
        ssoConfig: ssoConfig && typeof ssoConfig === 'object' ? ssoConfig : undefined,
      });

      const session = await store.createSession(admin.id, 'local');
      const baseUrl = getPublicBaseUrl(req);
      setSessionCookie(req, res, session.token, session.expiresAt);
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({
        token: session.token,
        user: store.toPublicUser(admin),
        credentials: {
          kdbxPassword: store.getUserKdbxPassword(admin.id),
          webdavFileUrl: `${baseUrl}/webdav/${encodeURIComponent(admin.username)}/vault.kdbx`,
          webdavBaseUrl: `${baseUrl}/webdav/${encodeURIComponent(admin.username)}/`,
          webdavUsername: admin.username,
          webdavToken: store.getUserWebDavToken(admin.id),
        },
        policy: store.getVaultPolicy(),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Einrichtung fehlgeschlagen' });
    }
  });

  router.post('/auth/login', async (req: Request, res: Response) => {
    if (store.needsBootstrap()) {
      res.status(409).json({ error: 'Bitte zuerst das Administrator-Konto einrichten' });
      return;
    }
    const clientIp = getClientIp(req);
    const ipLimit = loginIpLimiter.record(clientIp);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'Zu viele Anmeldeversuche. Bitte warten Sie einige Minuten und versuchen Sie es erneut.',
      });
      return;
    }

    const { identifier, password } = req.body ?? {};
    if (typeof identifier !== 'string' || typeof password !== 'string' || !identifier.trim() || !password) {
      res.status(400).json({ error: 'Benutzername und Passwort erforderlich' });
      return;
    }

    const accountKey = `${clientIp}|${identifier.trim().toLowerCase()}`;
    const accountLimit = loginAccountFailLimiter.check(accountKey);
    if (!accountLimit.allowed) {
      res.setHeader('Retry-After', String(accountLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'Zu viele fehlgeschlagene Anmeldeversuche. Bitte warten Sie einige Minuten.',
      });
      return;
    }

    const user = store.verifyLocalLogin(identifier, password);
    if (!user) {
      loginAccountFailLimiter.record(accountKey);
      res.status(401).json({ error: 'Anmeldedaten ungültig oder Konto gesperrt' });
      return;
    }
    loginAccountFailLimiter.reset(accountKey);

    const session = await store.createSession(user.id, 'local');
    const policyEval = evaluateLoginPasswordPolicy(password);
    setSessionCookie(req, res, session.token, session.expiresAt);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      token: session.token,
      user: store.toPublicUser(user),
      passwordPolicyCompliant: policyEval.valid,
    });
  });

  router.post('/auth/change-password', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const ipLimit = authActionIpLimiter.record(`chpwd:${getClientIp(req)}:${req.authUser!.id}`);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
        res.status(429).json({ error: 'Zu viele Passwortänderungsversuche. Bitte später erneut versuchen.' });
        return;
      }
      const { currentPassword, newPassword } = req.body ?? {};
      if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
        res.status(400).json({ error: 'Aktuelles und neues Passwort sind erforderlich' });
        return;
      }
      await store.changeOwnPassword(req.authUser!.id, currentPassword, newPassword, req.authToken);
      res.setHeader('Cache-Control', 'no-store');
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Passwort konnte nicht geändert werden' });
    }
  });

  router.post('/auth/logout', async (req: Request, res: Response) => {
    const bearer = getBearerToken(req);
    const cookieToken = parseCookies(req)[SESSION_COOKIE_NAME] || null;
    if (!bearer && cookieToken && !verifyCookieCsrf(req)) {
      res.status(403).json({ error: 'Ungültige Anfrageherkunft (CSRF-Schutz)' });
      return;
    }
    const token = bearer || cookieToken;
    if (token) {
      await store.revokeSession(token);
    }
    clearSessionCookie(req, res);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok: true });
  });

  router.get('/auth/me', requireAuth, (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    const userGroups = store
      .listGroups()
      .filter((g) => user.groupIds.includes(g.id))
      .map((g) => store.toPublicGroup(g));
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      user: store.toPublicUser(user),
      groups: userGroups,
      sessionExpiresAt: req.authSessionExpiresAt ?? null,
    });
  });

  // --- OpenID Connect (OIDC / OAuth 2.0 + PKCE S256 + JWKS) ---
  router.get('/sso/oidc/start', async (req: Request, res: Response) => {
    try {
      const ipLimit = authActionIpLimiter.record(`oidc-start:${getClientIp(req)}`);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
        res.status(429).json({ error: 'Zu viele SSO-Anfragen. Bitte später erneut versuchen.' });
        return;
      }
      if (store.needsBootstrap()) {
        res.status(409).json({ error: 'Bitte zuerst das Administrator-Konto einrichten' });
        return;
      }
      const baseUrl = getPublicBaseUrl(req);
      const redirectUri = `${baseUrl}/api/sso/oidc/callback`;
      const started = await startOidcAuthorization(store.getSsoConfig(), redirectUri);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        authorizationUrl: started.authorizationUrl,
        issuer: started.issuer,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'OIDC-Anmeldung konnte nicht gestartet werden' });
    }
  });

  router.get('/sso/oidc/login', async (req: Request, res: Response) => {
    try {
      const ipLimit = authActionIpLimiter.record(`oidc-login:${getClientIp(req)}`);
      if (!ipLimit.allowed) {
        res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
        res.status(429).send('Zu viele SSO-Anfragen. Bitte später erneut versuchen.');
        return;
      }
      if (store.needsBootstrap()) {
        res.redirect(302, '/?sso_error=' + encodeURIComponent('Bitte zuerst das Administrator-Konto einrichten'));
        return;
      }
      const baseUrl = getPublicBaseUrl(req);
      const redirectUri = `${baseUrl}/api/sso/oidc/callback`;
      const started = await startOidcAuthorization(store.getSsoConfig(), redirectUri);
      res.setHeader('Cache-Control', 'no-store');
      res.redirect(302, started.authorizationUrl);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'OIDC-Anmeldung konnte nicht gestartet werden';
      res.setHeader('Cache-Control', 'no-store');
      res.redirect(302, `/?sso_error=${encodeURIComponent(msg)}`);
    }
  });

  router.get(['/sso/oidc/callback', '/sso/oidc/callback/'], async (req: Request, res: Response) => {
    const cspNonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'nonce-${cspNonce}'; style-src 'nonce-${cspNonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
    );

    try {
      if (store.needsBootstrap()) {
        res.status(409).send(renderOidcCallbackHtml({ ok: false, error: 'TresorRS ist noch nicht eingerichtet.' }, cspNonce));
        return;
      }

      const providerError = typeof req.query.error === 'string' ? req.query.error.trim() : '';
      if (providerError) {
        const desc = typeof req.query.error_description === 'string' ? req.query.error_description.trim() : '';
        const msg = desc ? `${providerError}: ${desc}` : providerError;
        res.status(400).send(renderOidcCallbackHtml({ ok: false, error: `SSO-Anbieter meldete Fehler (${msg})` }, cspNonce));
        return;
      }

      const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
      const state = typeof req.query.state === 'string' ? req.query.state.trim() : '';
      if (!code || !state) {
        res
          .status(400)
          .send(renderOidcCallbackHtml({ ok: false, error: 'Fehlende OIDC-Antwortparameter (code oder state).' }, cspNonce));
        return;
      }

      const sso = store.getSsoConfig();
      if (!sso.enabled) {
        res.status(403).send(renderOidcCallbackHtml({ ok: false, error: 'Single Sign-On ist deaktiviert.' }, cspNonce));
        return;
      }

      const identity = await completeOidcCallback({
        code,
        state,
        config: sso,
        clientSecret: store.getEffectiveOidcClientSecret(),
      });

      const { user, provisioned } = await store.authenticateOrProvisionSsoUser({
        subject: identity.subject,
        email: identity.email,
        emailVerified: identity.emailVerified,
        displayName: identity.displayName,
        preferredUsername: identity.preferredUsername,
        groups: identity.groups,
      });

      const session = await store.createSession(user.id, 'sso');
      setSessionCookie(req, res, session.token, session.expiresAt);
      const exchangeCode = createSsoExchangeCode(session.token, user.id, provisioned);

      res.status(200).send(renderOidcCallbackHtml({ ok: true, exchangeCode }, cspNonce));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'SSO-Anmeldung fehlgeschlagen';
      res.status(400).send(renderOidcCallbackHtml({ ok: false, error: msg }, cspNonce));
    }
  });

  router.post('/sso/oidc/exchange', async (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    const ipLimit = authActionIpLimiter.record(`oidc-exchange:${getClientIp(req)}`);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({ error: 'Zu viele SSO-Anfragen. Bitte später erneut versuchen.' });
      return;
    }
    const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
    if (!code) {
      res.status(400).json({ error: 'Austausch-Code fehlt' });
      return;
    }
    const consumed = consumeSsoExchangeCode(code);
    if (!consumed) {
      res.status(401).json({ error: 'SSO-Anmeldecode ist ungültig oder abgelaufen. Bitte erneut anmelden.' });
      return;
    }
    const found = await store.getSession(consumed.token);
    if (!found) {
      res.status(401).json({ error: 'SSO-Sitzung abgelaufen' });
      return;
    }
    setSessionCookie(req, res, consumed.token, found.session.expiresAt);
    res.json({
      token: consumed.token,
      user: store.toPublicUser(found.user),
      provisioned: consumed.provisioned,
    });
  });

  router.post('/sso/test-discovery', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const requestedIssuer =
        typeof req.body?.issuerUrl === 'string' && req.body.issuerUrl.trim()
          ? req.body.issuerUrl.trim()
          : store.getSsoConfig().issuerUrl;
      if (!requestedIssuer) {
        res.status(400).json({ error: 'Bitte geben Sie zuerst eine Issuer / Discovery URL ein' });
        return;
      }
      const doc = await discoverOidcProvider(requestedIssuer, { bypassCache: true });
      const signingAlgs = doc.id_token_signing_alg_values_supported || [];
      const supportedSigningAlgs = signingAlgs.filter((alg) => SUPPORTED_JWT_ALGS.has(alg));
      const postQuantumSigningAlgs = signingAlgs.filter((alg) =>
        (POST_QUANTUM_JWT_ALGS as readonly string[]).includes(alg)
      );
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        issuer: doc.issuer,
        authorizationEndpoint: doc.authorization_endpoint,
        tokenEndpoint: doc.token_endpoint,
        userinfoEndpoint: doc.userinfo_endpoint || null,
        jwksUri: doc.jwks_uri,
        pkceS256Supported: !doc.code_challenge_methods_supported || doc.code_challenge_methods_supported.includes('S256'),
        authMethods: doc.token_endpoint_auth_methods_supported || [],
        signingAlgs,
        supportedSigningAlgs,
        postQuantumSigningAlgs,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'OIDC-Discovery-Prüfung fehlgeschlagen',
      });
    }
  });

  router.get('/sso/config', requireAuth, requireAdmin, (req: AuthedRequest, res: Response) => {
    const baseUrl = getPublicBaseUrl(req);
    const secretStatus = store.getOidcClientSecretStatus();
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      config: store.getSsoConfig(),
      oidcClientSecretConfigured: secretStatus.configured,
      oidcClientSecretSource: secretStatus.source,
      oidcClientSecretStoredInDb: secretStatus.storedInDb,
      oidcClientSecretDecryptable: secretStatus.decryptable,
      persistenceConfigured: hasPersistentEncryptionKey(),
      redirectUri: `${baseUrl}/api/sso/oidc/callback`,
    });
  });

  router.put('/sso/config', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const body = req.body ?? {};
      if (body.issuerUrl && !isSafeOidcUrl(String(body.issuerUrl), true)) {
        res.status(400).json({ error: 'Issuer-URL muss eine gültige HTTPS-Adresse sein' });
        return;
      }
      const updated = await store.updateSsoConfig({
        enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
        protocol: 'oidc',
        providerName: typeof body.providerName === 'string' ? body.providerName : undefined,
        issuerUrl: typeof body.issuerUrl === 'string' ? body.issuerUrl : undefined,
        clientId: typeof body.clientId === 'string' ? body.clientId : undefined,
        scopes: typeof body.scopes === 'string' ? body.scopes : undefined,
        groupClaim: typeof body.groupClaim === 'string' ? body.groupClaim : undefined,
        adminGroupValue: typeof body.adminGroupValue === 'string' ? body.adminGroupValue : undefined,
        autoProvisionUsers: typeof body.autoProvisionUsers === 'boolean' ? body.autoProvisionUsers : undefined,
        allowLocalFallback: typeof body.allowLocalFallback === 'boolean' ? body.allowLocalFallback : undefined,
        oidcClientSecret: typeof body.oidcClientSecret === 'string' ? body.oidcClientSecret : undefined,
        clearOidcClientSecret: body.clearOidcClientSecret === true,
      });
      const secretStatus = store.getOidcClientSecretStatus();
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        config: updated,
        oidcClientSecretConfigured: secretStatus.configured,
        oidcClientSecretSource: secretStatus.source,
        oidcClientSecretStoredInDb: secretStatus.storedInDb,
        oidcClientSecretDecryptable: secretStatus.decryptable,
        persistenceConfigured: hasPersistentEncryptionKey(),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Speichern fehlgeschlagen' });
    }
  });

  // --- User KDBX4 Vault ---
  router.get('/vault', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const payload = await readUserVaultPayload(req.authUser!);
      res.json(payload);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Tresor konnte nicht geöffnet werden' });
    }
  });

  router.post('/vault/entries', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const body = req.body ?? {};
      if (typeof body.title !== 'string' || !body.title.trim()) {
        res.status(400).json({ error: 'Titel ist erforderlich' });
        return;
      }

      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      const createdId = await upsertKdbxEntry(db, {
        folderId: typeof body.folderId === 'string' ? body.folderId : undefined,
        title: String(body.title),
        username: String(body.username || ''),
        password: String(body.password || ''),
        url: sanitizeEntryUrl(String(body.url || '')),
        notes: String(body.notes || ''),
        totpSecret: String(body.totpSecret || ''),
        tags: Array.isArray(body.tags) ? body.tags.map(String) : [],
        customFields: parseCustomFieldsInput(body.customFields),
        passkey: parsePasskeyInput(body.passkey),
        sshKey: parseSshKeyInput(body.sshKey),
        newAttachments: parseNewAttachmentsInput(body.newAttachments),
        expires: typeof body.expires === 'boolean' ? body.expires : undefined,
        expiryTime: typeof body.expiryTime === 'string' ? body.expiryTime : null,
        autoType: parseAutoTypeInput(body.autoType),
        overrideUrl: typeof body.overrideUrl === 'string' ? sanitizeEntryUrl(body.overrideUrl) : undefined,
        isFavorite: Boolean(body.isFavorite),
      });

      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.status(201).json({ entryId: createdId, vault: payload });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Eintrag konnte nicht erstellt werden' });
    }
  }));

  router.put('/vault/entries/:entryId', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const entryId = String(req.params.entryId || '');
      const body = req.body ?? {};
      if (typeof body.title !== 'string' || !body.title.trim()) {
        res.status(400).json({ error: 'Titel ist erforderlich' });
        return;
      }

      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      await upsertKdbxEntry(db, {
        id: entryId,
        folderId: typeof body.folderId === 'string' ? body.folderId : undefined,
        title: String(body.title),
        username: String(body.username || ''),
        password: String(body.password || ''),
        url: sanitizeEntryUrl(String(body.url || '')),
        notes: String(body.notes || ''),
        totpSecret: String(body.totpSecret || ''),
        tags: Array.isArray(body.tags) ? body.tags.map(String) : [],
        customFields: parseCustomFieldsInput(body.customFields),
        passkey: parsePasskeyInput(body.passkey),
        sshKey: parseSshKeyInput(body.sshKey),
        newAttachments: parseNewAttachmentsInput(body.newAttachments),
        removeAttachmentNames: Array.isArray(body.removeAttachmentNames)
          ? body.removeAttachmentNames.map(String)
          : undefined,
        expires: typeof body.expires === 'boolean' ? body.expires : undefined,
        expiryTime: typeof body.expiryTime === 'string' ? body.expiryTime : null,
        autoType: parseAutoTypeInput(body.autoType),
        overrideUrl: typeof body.overrideUrl === 'string' ? sanitizeEntryUrl(body.overrideUrl) : undefined,
        isFavorite: Boolean(body.isFavorite),
      });

      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.json({ entryId, vault: payload });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Eintrag konnte nicht aktualisiert werden' });
    }
  }));

  router.delete('/vault/entries/:entryId', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const entryId = String(req.params.entryId || '');
      const permanent =
        req.query.permanent === '1' ||
        req.query.permanent === 'true' ||
        req.body?.permanent === true;
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      const result = deleteKdbxEntry(db, entryId, { permanent });
      if (!result.deleted) {
        res.status(404).json({ error: 'Eintrag nicht gefunden' });
        return;
      }

      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.json({ vault: payload, permanent: result.permanent });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Eintrag konnte nicht gelöscht werden' });
    }
  }));

  // --- KDBX4 Entry History (KeePassXC-kompatibler Änderungsverlauf) ---
  router.post(
    '/vault/entries/:entryId/history/:historyIndex/restore',
    requireAuth,
    withLockedVault(async (req: AuthedRequest, res: Response) => {
      try {
        const user = req.authUser!;
        const entryId = String(req.params.entryId || '');
        const rawIndex = String(req.params.historyIndex || '');
        if (!/^\d+$/.test(rawIndex)) {
          res.status(400).json({ error: 'Ungültiger Verlaufsindex' });
          return;
        }
        const historyIndex = Number.parseInt(rawIndex, 10);
        const kdbxPassword = store.getUserKdbxPassword(user.id);
        const bytes = await store.readVaultBytes(user.id);
        const db = await openKdbxBuffer(bytes, kdbxPassword);

        const restored = restoreKdbxEntryHistory(db, entryId, historyIndex);
        if (!restored) {
          res.status(404).json({ error: 'Verlaufsversion nicht gefunden' });
          return;
        }

        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
        res.json({ entryId, vault: payload });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Version konnte nicht wiederhergestellt werden',
        });
      }
    })
  );

  router.delete(
    '/vault/entries/:entryId/history/:historyIndex',
    requireAuth,
    withLockedVault(async (req: AuthedRequest, res: Response) => {
      try {
        const user = req.authUser!;
        const entryId = String(req.params.entryId || '');
        const rawIndex = String(req.params.historyIndex || '');
        if (!/^\d+$/.test(rawIndex)) {
          res.status(400).json({ error: 'Ungültiger Verlaufsindex' });
          return;
        }
        const historyIndex = Number.parseInt(rawIndex, 10);
        const kdbxPassword = store.getUserKdbxPassword(user.id);
        const bytes = await store.readVaultBytes(user.id);
        const db = await openKdbxBuffer(bytes, kdbxPassword);

        const deleted = deleteKdbxEntryHistoryItem(db, entryId, historyIndex);
        if (!deleted) {
          res.status(404).json({ error: 'Verlaufsversion nicht gefunden' });
          return;
        }

        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
        res.json({ entryId, vault: payload });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Verlaufsversion konnte nicht gelöscht werden',
        });
      }
    })
  );

  router.delete(
    '/vault/entries/:entryId/history',
    requireAuth,
    withLockedVault(async (req: AuthedRequest, res: Response) => {
      try {
        const user = req.authUser!;
        const entryId = String(req.params.entryId || '');
        const kdbxPassword = store.getUserKdbxPassword(user.id);
        const bytes = await store.readVaultBytes(user.id);
        const db = await openKdbxBuffer(bytes, kdbxPassword);

        const result = clearKdbxEntryHistory(db, entryId);
        if (!result.cleared) {
          res.status(404).json({ error: 'Eintrag nicht gefunden' });
          return;
        }

        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
        res.json({ entryId, removedCount: result.removedCount, vault: payload });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Verlauf konnte nicht geleert werden',
        });
      }
    })
  );

  // --- KDBX4 Recycle Bin (Papierkorb) ---
  router.post(
    '/vault/recycle-bin/entries/:entryId/restore',
    requireAuth,
    withLockedVault(async (req: AuthedRequest, res: Response) => {
      try {
        const user = req.authUser!;
        const entryId = String(req.params.entryId || '');
        const targetFolderId =
          typeof req.body?.targetFolderId === 'string' ? req.body.targetFolderId.trim() : undefined;
        const kdbxPassword = store.getUserKdbxPassword(user.id);
        const bytes = await store.readVaultBytes(user.id);
        const db = await openKdbxBuffer(bytes, kdbxPassword);

        const result = restoreKdbxEntry(db, entryId, targetFolderId);
        if (!result.restored) {
          res.status(404).json({ error: 'Eintrag im Papierkorb nicht gefunden' });
          return;
        }

        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
        res.json({ vault: payload, targetFolderId: result.targetFolderId });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Eintrag konnte nicht wiederhergestellt werden',
        });
      }
    })
  );

  router.post(
    '/vault/recycle-bin/folders/:folderId/restore',
    requireAuth,
    withLockedVault(async (req: AuthedRequest, res: Response) => {
      try {
        const user = req.authUser!;
        const folderId = String(req.params.folderId || '');
        const kdbxPassword = store.getUserKdbxPassword(user.id);
        const bytes = await store.readVaultBytes(user.id);
        const db = await openKdbxBuffer(bytes, kdbxPassword);

        const result = restoreKdbxFolder(db, folderId);
        if (!result.restored) {
          res.status(404).json({ error: 'Ordner im Papierkorb nicht gefunden' });
          return;
        }

        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
        res.json({ vault: payload, folderName: result.folderName });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Ordner konnte nicht wiederhergestellt werden',
        });
      }
    })
  );

  router.delete(
    '/vault/recycle-bin/folders/:folderId',
    requireAuth,
    withLockedVault(async (req: AuthedRequest, res: Response) => {
      try {
        const user = req.authUser!;
        const folderId = String(req.params.folderId || '');
        const kdbxPassword = store.getUserKdbxPassword(user.id);
        const bytes = await store.readVaultBytes(user.id);
        const db = await openKdbxBuffer(bytes, kdbxPassword);

        const deleted = deleteKdbxRecycledFolder(db, folderId);
        if (!deleted) {
          res.status(404).json({ error: 'Ordner im Papierkorb nicht gefunden' });
          return;
        }

        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
        res.json({ vault: payload });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Ordner konnte nicht endgültig gelöscht werden',
        });
      }
    })
  );

  router.delete('/vault/recycle-bin', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      const result = emptyKdbxRecycleBin(db);
      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.json({
        vault: payload,
        deletedEntries: result.deletedEntries,
        deletedFolders: result.deletedFolders,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Papierkorb konnte nicht geleert werden',
      });
    }
  }));

  // --- KDBX4 Entry Attachments (KeePassXC Binary Attachments) ---
  router.post('/vault/entries/:entryId/attachments', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const entryId = String(req.params.entryId || '');
      const { name, contentBase64, protected: isProtected } = req.body ?? {};
      if (typeof name !== 'string' || !name.trim() || typeof contentBase64 !== 'string' || !contentBase64.trim()) {
        res.status(400).json({ error: 'Dateiname und Inhalt sind erforderlich' });
        return;
      }
      const buf = Buffer.from(contentBase64, 'base64');
      if (buf.byteLength === 0) {
        res.status(400).json({ error: 'Leere Datei kann nicht angehängt werden' });
        return;
      }
      if (buf.byteLength > MAX_ATTACHMENT_BYTES) {
        res.status(413).json({ error: 'Anhang überschreitet das maximale Limit von 5 MB' });
        return;
      }

      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      const safeName = await addKdbxAttachment(db, entryId, name, new Uint8Array(buf), Boolean(isProtected));
      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.status(201).json({ attachmentName: safeName, vault: payload });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Anhang konnte nicht gespeichert werden' });
    }
  }));

  router.get('/vault/entries/:entryId/attachments/:filename', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const entryId = String(req.params.entryId || '');
      const filename = String(req.params.filename || '');
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      const found = readKdbxAttachmentBytes(db, entryId, filename);
      if (!found) {
        res.status(404).json({ error: 'Anhang nicht gefunden' });
        return;
      }
      const safeDownloadName = sanitizeAttachmentName(found.name);
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Length', String(found.bytes.byteLength));
      res.send(Buffer.from(found.bytes));
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Download fehlgeschlagen' });
    }
  });

  router.delete('/vault/entries/:entryId/attachments/:filename', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const entryId = String(req.params.entryId || '');
      const filename = String(req.params.filename || '');
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);

      const removed = removeKdbxAttachment(db, entryId, filename);
      if (!removed) {
        res.status(404).json({ error: 'Anhang nicht gefunden' });
        return;
      }
      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.json({ vault: payload });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Anhang konnte nicht gelöscht werden' });
    }
  }));

  // --- KeePassXC Key Generators (SSH Ed25519 & WebAuthn Passkey P-256) ---
  router.post('/vault/generate-ssh-key', requireAuth, (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const comment = typeof req.body?.comment === 'string' && req.body.comment.trim()
        ? req.body.comment.trim()
        : `${user.username}@tresor-rs`;
      const generated = generateSshEd25519Keypair(comment);
      res.setHeader('Cache-Control', 'no-store');
      res.json(generated);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'SSH-Schlüssel konnte nicht erzeugt werden' });
    }
  });

  router.post('/vault/generate-passkey', requireAuth, (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const relyingParty = typeof req.body?.relyingParty === 'string' ? req.body.relyingParty : 'example.com';
      const username = typeof req.body?.username === 'string' && req.body.username.trim()
        ? req.body.username.trim()
        : user.email || user.username;
      const generated = generatePasskeyCredential(relyingParty, username);
      res.setHeader('Cache-Control', 'no-store');
      res.json(generated);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Passkey konnte nicht erzeugt werden' });
    }
  });

  router.post('/vault/folders', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const name = String(req.body?.name || '').trim();
      const parentFolderId =
        typeof req.body?.parentFolderId === 'string' && req.body.parentFolderId.trim()
          ? req.body.parentFolderId.trim()
          : null;
      if (!name || name.length > 64) {
        res.status(400).json({ error: 'Ordnername muss zwischen 1 und 64 Zeichen lang sein' });
        return;
      }
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);
      const folderId = createKdbxFolder(db, name, parentFolderId);
      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.status(201).json({ folderId, vault: payload });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Ordner konnte nicht erstellt werden' });
    }
  }));

  router.put('/vault/folders/:folderId', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const folderId = String(req.params.folderId || '');
      const hasName = req.body?.name !== undefined;
      const name = hasName ? String(req.body?.name || '').trim() : undefined;
      if (hasName && (!name || name.length > 64)) {
        res.status(400).json({ error: 'Ordnername muss zwischen 1 und 64 Zeichen lang sein' });
        return;
      }
      const hasParent = req.body?.parentFolderId !== undefined;
      const parentFolderId = hasParent
        ? typeof req.body.parentFolderId === 'string' && req.body.parentFolderId.trim()
          ? req.body.parentFolderId.trim()
          : null
        : undefined;
      if (!hasName && !hasParent) {
        res.status(400).json({ error: 'Ordnername oder übergeordneter Ordner erforderlich' });
        return;
      }
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);
      const result = updateKdbxFolder(db, folderId, { name, parentFolderId });
      if (!result.updated) {
        res.status(404).json({ error: 'Ordner nicht gefunden oder geschützter Stammordner' });
        return;
      }
      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      const updatedFolder = payload.folders.find((f) => f.id === folderId);
      const updatedShareCount = await store.syncRenamedFolderShares(
        user.id,
        folderId,
        updatedFolder?.path || result.name
      );
      res.json({ folderId, vault: payload, updatedShareCount });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Ordner konnte nicht aktualisiert werden' });
    }
  }));

  router.delete('/vault/folders/:folderId', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const folderId = String(req.params.folderId || '');
      const rawMoveTo =
        typeof req.query.moveToFolderId === 'string'
          ? req.query.moveToFolderId
          : typeof req.body?.moveToFolderId === 'string'
            ? req.body.moveToFolderId
            : '';
      const moveToFolderId = rawMoveTo.trim() || undefined;
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const bytes = await store.readVaultBytes(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);
      const result = deleteKdbxFolder(db, folderId, moveToFolderId);
      if (!result.deleted) {
        res.status(404).json({ error: 'Ordner nicht gefunden oder geschützter Stammordner' });
        return;
      }
      const nextBytes = await serializeKdbx(db);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const removedShareCount = await store.cleanupDeletedFolderShares(user.id, folderId);
      const payload = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      res.json({
        vault: payload,
        movedEntriesCount: result.movedCount,
        removedShareCount,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Ordner konnte nicht gelöscht werden' });
    }
  }));

  // --- Multi-Format & External KeePass (.kdbx) Import (available to every user) ---
  const VALID_IMPORT_HINTS = new Set<ImportFormatHint>([
    'auto',
    'kdbx',
    'bitwarden_json',
    'bitwarden_csv',
    'onepassword_csv',
    'keepass_csv',
    'browser_csv',
    'lastpass_csv',
    'generic_csv',
  ]);

  function decodeImportUpload(body: Record<string, unknown>): {
    filename: string;
    formatHint: ImportFormatHint;
    rawBytes: Uint8Array;
    isKdbx: boolean;
    kdbxPassword: string;
    keyFileBytes?: Uint8Array;
  } {
    const filename = String(body.filename || 'import.csv').trim().slice(0, 200);
    const rawHint = String(body.formatHint || 'auto').trim() as ImportFormatHint;
    const formatHint: ImportFormatHint = VALID_IMPORT_HINTS.has(rawHint) ? rawHint : 'auto';
    const contentBase64 = typeof body.contentBase64 === 'string' ? body.contentBase64.trim() : '';
    if (!contentBase64) {
      throw new Error('Keine Import-Datei übermittelt');
    }

    const cleanedB64 = contentBase64.includes(',') ? contentBase64.split(',').pop() || '' : contentBase64;
    const buf = Buffer.from(cleanedB64, 'base64');
    if (buf.byteLength === 0) {
      throw new Error('Import-Datei ist leer oder ungültig kodiert');
    }
    const rawBytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);

    const isKdbx =
      formatHint === 'kdbx' ||
      filename.toLowerCase().endsWith('.kdbx') ||
      validateKdbxAnyMagic(rawBytes);

    if (isKdbx && rawBytes.byteLength > MAX_IMPORT_KDBX_BYTES) {
      throw new Error('KDBX-Datei überschreitet das Limit von 20 MB');
    }
    if (!isKdbx && rawBytes.byteLength > MAX_IMPORT_TEXT_BYTES) {
      throw new Error('Import-Datei überschreitet das Limit von 10 MB');
    }

    let keyFileBytes: Uint8Array | undefined;
    if (typeof body.keyFileBase64 === 'string' && body.keyFileBase64.trim()) {
      const cleanedKey = body.keyFileBase64.includes(',')
        ? body.keyFileBase64.split(',').pop() || ''
        : body.keyFileBase64.trim();
      const keyBuf = Buffer.from(cleanedKey, 'base64');
      if (keyBuf.byteLength > MAX_IMPORT_KEYFILE_BYTES) {
        throw new Error('Schlüsseldatei überschreitet das Limit von 512 KB');
      }
      if (keyBuf.byteLength > 0) {
        keyFileBytes = new Uint8Array(keyBuf.buffer, keyBuf.byteOffset, keyBuf.byteLength);
      }
    }

    const kdbxPassword = typeof body.kdbxPassword === 'string' ? body.kdbxPassword : '';

    return {
      filename,
      formatHint,
      rawBytes,
      isKdbx,
      kdbxPassword,
      keyFileBytes,
    };
  }

  router.post('/vault/import/preview', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      res.setHeader('Cache-Control', 'no-store');
      const upload = decodeImportUpload((req.body ?? {}) as Record<string, unknown>);

      // Load caller's current vault to detect duplicates
      const userVault = await readUserVaultPayload(user);
      const existingDuplicateKeys = new Set(
        userVault.entries.map((e) => buildDuplicateKey(e.title, e.username, e.url))
      );

      if (upload.isKdbx) {
        const externalDb = await openExternalKdbxBuffer(
          upload.rawBytes,
          upload.kdbxPassword,
          upload.keyFileBytes
        );
        const summary = extractExternalKdbxSummary(externalDb);
        const previewStats = buildKdbxPreviewItems(summary, existingDuplicateKeys);

        const dto: VaultImportPreviewDto = {
          detectedFormat: 'kdbx',
          detectedFormatLabel: `KeePass / KeePassXC (KDBX ${summary.formatVersion})`,
          totalEntries: summary.entries.length,
          duplicateCount: previewStats.duplicateCount,
          newEntriesCount: Math.max(0, summary.entries.length - previewStats.duplicateCount),
          folderCount: previewStats.folders.length,
          folders: previewStats.folders,
          totpCount: previewStats.totpCount,
          customFieldEntryCount: previewStats.customFieldEntryCount,
          attachmentCount: previewStats.attachmentCount,
          sshKeyCount: previewStats.sshKeyCount,
          passkeyCount: previewStats.passkeyCount,
          warnings: summary.warnings,
          sampleEntries: previewStats.items,
        };
        res.json(dto);
        return;
      }

      const decodedText = new TextDecoder('utf-8', { fatal: false }).decode(upload.rawBytes);
      const parsed = parseTextImportFile(upload.filename, decodedText, upload.formatHint);

      let duplicateCount = 0;
      let totpCount = 0;
      let customFieldEntryCount = 0;
      let passkeyCount = 0;
      const folderSet = new Set<string>();
      const sampleEntries: VaultImportPreviewItemDto[] = [];

      for (const entry of parsed.entries) {
        folderSet.add(entry.folder || 'Importiert');
        const isDuplicate = existingDuplicateKeys.has(
          buildDuplicateKey(entry.title, entry.username, entry.url)
        );
        if (isDuplicate) duplicateCount++;
        if (entry.totpSecret) totpCount++;
        if (entry.customFields.length > 0) customFieldEntryCount++;
        if (entry.passkey) passkeyCount++;

        if (sampleEntries.length < 50) {
          sampleEntries.push({
            title: entry.title,
            username: entry.username,
            url: entry.url,
            folder: entry.folder || 'Importiert',
            hasPassword: entry.password.length > 0,
            hasTotp: Boolean(entry.totpSecret),
            customFieldCount: entry.customFields.length,
            attachmentCount: 0,
            hasSshKey: false,
            hasPasskey: Boolean(entry.passkey),
            isDuplicate,
          });
        }
      }

      const dto: VaultImportPreviewDto = {
        detectedFormat: parsed.detectedFormat,
        detectedFormatLabel: parsed.detectedFormatLabel,
        totalEntries: parsed.entries.length,
        duplicateCount,
        newEntriesCount: Math.max(0, parsed.entries.length - duplicateCount),
        folderCount: folderSet.size,
        folders: Array.from(folderSet),
        totpCount,
        customFieldEntryCount,
        attachmentCount: 0,
        sshKeyCount: 0,
        passkeyCount,
        warnings: parsed.warnings,
        sampleEntries,
      };
      res.json(dto);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Import-Datei konnte nicht analysiert werden',
      });
    }
  });

  router.post('/vault/import', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      res.setHeader('Cache-Control', 'no-store');
      const body = (req.body ?? {}) as Record<string, unknown>;
      const upload = decodeImportUpload(body);

      const folderMode: ImportFolderMode = body.folderMode === 'single' ? 'single' : 'preserve';
      const duplicateMode: ImportDuplicateMode =
        body.duplicateMode === 'import_all' ? 'import_all' : 'skip';
      const targetFolderId =
        typeof body.targetFolderId === 'string' && body.targetFolderId.trim()
          ? body.targetFolderId.trim()
          : undefined;
      const newFolderName =
        typeof body.newFolderName === 'string' && body.newFolderName.trim()
          ? body.newFolderName.trim().slice(0, 64)
          : undefined;

      // Open caller's own KDBX4 vault
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const userBytes = await store.readVaultBytes(user.id);
      const targetDb = await openKdbxBuffer(userBytes, kdbxPassword);

      const currentPayload = extractVaultData(
        targetDb,
        userBytes.byteLength,
        user.vaultUpdatedAt,
        user.vaultEtag
      );
      const existingDuplicateKeys = new Set(
        currentPayload.entries.map((e) => buildDuplicateKey(e.title, e.username, e.url))
      );

      let detectedFormat = 'generic_csv';
      let detectedFormatLabel = 'CSV-Import';
      let importedCount = 0;
      let skippedDuplicates = 0;
      let createdFolders: string[] = [];
      let warnings: string[] = [];

      if (upload.isKdbx) {
        const externalDb = await openExternalKdbxBuffer(
          upload.rawBytes,
          upload.kdbxPassword,
          upload.keyFileBytes
        );
        const formatVersion = `${externalDb.header.versionMajor}.${externalDb.header.versionMinor}`;
        detectedFormat = 'kdbx';
        detectedFormatLabel = `KeePass / KeePassXC (KDBX ${formatVersion})`;

        const result = await importExternalKdbxIntoTarget(externalDb, targetDb, {
          folderMode,
          targetFolderId,
          newFolderName,
          duplicateMode,
          existingDuplicateKeys,
        });
        importedCount = result.importedCount;
        skippedDuplicates = result.skippedDuplicates;
        createdFolders = result.createdFolders;
        warnings = result.warnings;
      } else {
        const decodedText = new TextDecoder('utf-8', { fatal: false }).decode(upload.rawBytes);
        const parsed = parseTextImportFile(upload.filename, decodedText, upload.formatHint);
        detectedFormat = parsed.detectedFormat;
        detectedFormatLabel = parsed.detectedFormatLabel;
        warnings = parsed.warnings;

        const result = await importNormalizedEntriesIntoTarget(parsed.entries, targetDb, {
          folderMode,
          targetFolderId,
          newFolderName,
          duplicateMode,
          existingDuplicateKeys,
        });
        importedCount = result.importedCount;
        skippedDuplicates = result.skippedDuplicates;
        createdFolders = result.createdFolders;
      }

      const nextBytes = await serializeKdbx(targetDb);
      const meta = await store.writeVaultBytes(user.id, nextBytes, false);
      const vault = extractVaultData(targetDb, meta.size, meta.updatedAt, meta.etag);

      const response: VaultImportResultDto = {
        detectedFormat,
        detectedFormatLabel,
        importedCount,
        skippedDuplicates,
        createdFolders,
        warnings,
        vault,
      };
      res.status(201).json(response);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Import in den Tresor fehlgeschlagen',
      });
    }
  }));

  // --- Auto-generated KDBX4 Password & WebDAV Credentials ---
  router.get('/vault/credentials', requireAuth, (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    const baseUrl = getPublicBaseUrl(req);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      username: user.username,
      kdbxPassword: store.getUserKdbxPassword(user.id),
      kdbxPasswordRotatedAt: user.kdbxPasswordRotatedAt,
      webdavBaseUrl: `${baseUrl}/webdav/${encodeURIComponent(user.username)}/`,
      webdavFileUrl: `${baseUrl}/webdav/${encodeURIComponent(user.username)}/vault.kdbx`,
      webdavUsername: user.username,
      webdavToken: store.getUserWebDavToken(user.id),
      webdavTokenRotatedAt: user.webdavTokenRotatedAt,
      vaultSizeBytes: user.vaultSizeBytes,
      vaultEtag: user.vaultEtag,
      vaultUpdatedAt: user.vaultUpdatedAt,
      lastWebDavSyncAt: user.lastWebDavSyncAt,
    });
  });

  router.post('/vault/rotate-kdbx-password', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const result = await store.rotateUserKdbxPassword(user.id);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        kdbxPassword: result.newPassword,
        kdbxPasswordRotatedAt: result.rotatedAt,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Rotation fehlgeschlagen' });
    }
  });

  router.post('/vault/rotate-webdav-token', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const result = await store.rotateUserWebDavToken(user.id);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        webdavToken: result.token,
        webdavTokenRotatedAt: result.rotatedAt,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Token-Rotation fehlgeschlagen' });
    }
  });

  router.get('/vault/download', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const bytes = await store.readVaultBytes(user.id);
      res.setHeader('Content-Type', 'application/x-keepass2');
      res.setHeader('Content-Disposition', `attachment; filename="${user.username}.kdbx"`);
      res.setHeader('Content-Length', String(bytes.byteLength));
      res.setHeader('Cache-Control', 'no-store');
      res.send(Buffer.from(bytes));
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Download fehlgeschlagen' });
    }
  });

  router.post('/vault/webdav-selftest', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const started = performance.now();
      const bytes = await store.readVaultBytes(user.id);
      const magic = validateKdbx4Magic(bytes);
      const kdbxPassword = store.getUserKdbxPassword(user.id);
      const db = await openKdbxBuffer(bytes, kdbxPassword);
      const payload = extractVaultData(db, bytes.byteLength, user.vaultUpdatedAt, user.vaultEtag);
      const webdavToken = store.getUserWebDavToken(user.id);
      const authVerified = Boolean(store.verifyWebDavCredentials(user.username, webdavToken));
      const durationMs = Math.round(performance.now() - started);

      res.json({
        ok: magic.valid && authVerified,
        kdbxVersion: magic.version || payload.meta.formatVersion,
        kdf: payload.meta.kdf,
        cipher: payload.meta.cipher,
        fileSizeBytes: bytes.byteLength,
        etag: user.vaultEtag,
        entryCount: payload.meta.entryCount,
        basicAuthVerified: authVerified,
        durationMs,
        checkedAt: new Date().toISOString(),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'WebDAV-Selbsttest fehlgeschlagen' });
    }
  });

  // --- User Management (Admin) ---
  router.get('/users', requireAuth, requireAdmin, (_req: AuthedRequest, res: Response) => {
    res.json({
      users: store.listUsers().map((u) => store.toPublicUser(u)),
    });
  });

  router.post('/users', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const { username, email, displayName, role, authSource, password, canShare, groupIds } = req.body ?? {};
      const user = await store.createUser({
        username: String(username || ''),
        email: String(email || ''),
        displayName: String(displayName || ''),
        role: role === 'admin' ? 'admin' : 'member',
        authSource: authSource === 'oidc' ? 'oidc' : 'local',
        password: authSource === 'local' || !authSource ? String(password || '') : null,
        canShare: Boolean(canShare),
        groupIds: Array.isArray(groupIds) ? groupIds.map(String) : [],
      });
      res.status(201).json({
        user: store.toPublicUser(user),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Benutzer konnte nicht erstellt werden' });
    }
  });

  router.patch('/users/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const id = String(req.params.id || '');
      const { displayName, email, role, active, canShare, groupIds, password } = req.body ?? {};
      const updated = await store.updateUser(id, {
        displayName: typeof displayName === 'string' ? displayName : undefined,
        email: typeof email === 'string' ? email : undefined,
        role: role === 'admin' ? 'admin' : role === 'member' ? 'member' : undefined,
        active: typeof active === 'boolean' ? active : undefined,
        canShare: typeof canShare === 'boolean' ? canShare : undefined,
        groupIds: Array.isArray(groupIds) ? groupIds.map(String) : undefined,
        password: typeof password === 'string' && password !== '' ? password : undefined,
      });
      res.json({ user: store.toPublicUser(updated) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Aktualisierung fehlgeschlagen' });
    }
  });

  router.delete('/users/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const id = String(req.params.id || '');
      if (id === req.authUser!.id) {
        res.status(400).json({ error: 'Sie können Ihr eigenes Konto nicht löschen' });
        return;
      }
      await store.deleteUser(id);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Benutzer konnte nicht gelöscht werden' });
    }
  });

  // --- Group Management ---
  router.get('/groups', requireAuth, (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    const isAdmin = user.role === 'admin';
    const allGroups = store.listGroups();
    const visible = isAdmin ? allGroups : allGroups.filter((g) => user.groupIds.includes(g.id));
    res.json({
      groups: visible.map((g) => store.toPublicGroup(g)),
    });
  });

  router.post('/groups', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const { name, description, ssoGroupClaimValue, canShare, memberIds } = req.body ?? {};
      const group = await store.createGroup({
        name: String(name || ''),
        description: String(description || ''),
        ssoGroupClaimValue: String(ssoGroupClaimValue || ''),
        canShare: Boolean(canShare),
        memberIds: Array.isArray(memberIds) ? memberIds.map(String) : [],
      });
      res.status(201).json({ group: store.toPublicGroup(group) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Gruppe konnte nicht erstellt werden' });
    }
  });

  router.patch('/groups/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const id = String(req.params.id || '');
      const { name, description, ssoGroupClaimValue, canShare, memberIds } = req.body ?? {};
      const group = await store.updateGroup(id, {
        name: typeof name === 'string' ? name : undefined,
        description: typeof description === 'string' ? description : undefined,
        ssoGroupClaimValue: typeof ssoGroupClaimValue === 'string' ? ssoGroupClaimValue : undefined,
        canShare: typeof canShare === 'boolean' ? canShare : undefined,
        memberIds: Array.isArray(memberIds) ? memberIds.map(String) : undefined,
      });
      res.json({ group: store.toPublicGroup(group) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Gruppe konnte nicht aktualisiert werden' });
    }
  });

  router.delete('/groups/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const id = String(req.params.id || '');
      await store.deleteGroup(id);
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Gruppe konnte nicht gelöscht werden' });
    }
  });

  // --- Read-Only Web Shares & Manual One-Time KDBX4 Import ---
  router.get('/shares/recipients', requireAuth, (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    if (!store.userCanShare(user)) {
      res.status(403).json({ error: 'Sie besitzen keine Berechtigung zum Teilen von Einträgen' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(store.listShareDirectory(user.id));
  });

  router.get('/shares', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const incomingRecords = store.listIncomingShareRecords(user);
      const outgoing = store.listOutgoingShares(user.id);

      // Cache opened owner KDBX4 vaults per request so multiple shares from the same owner only decrypt once
      const ownerDbCache = new Map<string, Awaited<ReturnType<typeof openKdbxBuffer>>>();
      const incoming: IncomingShareDto[] = [];

      for (const item of incomingRecords) {
        let ownerDb = ownerDbCache.get(item.owner.id);
        if (!ownerDb) {
          try {
            const bytes = await store.readVaultBytes(item.owner.id);
            const pwd = store.getUserKdbxPassword(item.owner.id);
            ownerDb = await openKdbxBuffer(bytes, pwd);
            ownerDbCache.set(item.owner.id, ownerDb);
          } catch {
            ownerDb = undefined;
          }
        }

        const resolved = ownerDb
          ? resolveKdbxShareSource(
              ownerDb,
              item.share.itemType,
              item.share.sourceItemId,
              item.share.sharedFields
            )
          : null;
        const impInfo = store.getShareImportInfo(item.share.id, user.id);

        incoming.push({
          id: item.share.id,
          ownerUserId: item.owner.id,
          ownerUsername: item.owner.username,
          ownerDisplayName: item.owner.displayName,
          itemType: item.share.itemType,
          sourceItemId: item.share.sourceItemId,
          sourceLabel: resolved?.label || item.share.sourceLabel,
          targetType: item.share.targetType,
          targetId: item.share.targetId,
          targetName: item.targetName,
          note: item.share.note,
          sharedFields: item.share.sharedFields,
          createdAt: item.share.createdAt,
          sourceAvailable: Boolean(resolved),
          importCount: impInfo.importCount,
          lastImportedAt: impInfo.lastImportedAt,
          entries: resolved?.entries || [],
        });
      }

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        canShare: store.userCanShare(user),
        incoming,
        outgoing,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Freigaben konnten nicht geladen werden' });
    }
  });

  router.post('/shares', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      if (!store.userCanShare(user)) {
        res.status(403).json({
          error: 'Sie besitzen keine Benutzer- oder Gruppenberechtigung zum Teilen von Einträgen oder Ordnern',
        });
        return;
      }

      const body = req.body ?? {};
      const itemType = body.itemType === 'folder' ? 'folder' : body.itemType === 'entry' ? 'entry' : null;
      const targetType = body.targetType === 'group' ? 'group' : body.targetType === 'user' ? 'user' : null;
      const sourceItemId = String(body.sourceItemId || '').trim();
      const targetId = String(body.targetId || '').trim();
      const note = typeof body.note === 'string' ? body.note : '';
      const sharedFields = normalizeShareFieldOptions(body.sharedFields);

      if (!itemType || !targetType || !sourceItemId || !targetId) {
        res.status(400).json({ error: 'Eintrag/Ordner und Empfänger sind erforderlich' });
        return;
      }

      // Verify ownership: source entry or folder MUST exist inside the caller's own KDBX4 file
      const bytes = await store.readVaultBytes(user.id);
      const pwd = store.getUserKdbxPassword(user.id);
      const db = await openKdbxBuffer(bytes, pwd);
      const resolved = resolveKdbxShareSource(db, itemType, sourceItemId);
      if (!resolved) {
        res.status(404).json({ error: 'Der gewählte Eintrag oder Ordner wurde in Ihrem Tresor nicht gefunden' });
        return;
      }

      const { share, updated } = await store.createShare(user, {
        itemType,
        sourceItemId,
        sourceLabel: resolved.label,
        targetType,
        targetId,
        note,
        sharedFields,
      });

      res.setHeader('Cache-Control', 'no-store');
      res.status(updated ? 200 : 201).json({ share, updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Freigabe konnte nicht erstellt werden' });
    }
  });

  router.patch('/shares/:shareId', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const shareId = String(req.params.shareId || '');
      const body = req.body ?? {};
      const share = await store.updateShare(user, shareId, {
        note: typeof body.note === 'string' ? body.note : undefined,
        sharedFields: body.sharedFields !== undefined ? normalizeShareFieldOptions(body.sharedFields) : undefined,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json({ share });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Freigabe konnte nicht aktualisiert werden';
      res.status(msg.includes('dürfen nur') ? 403 : 400).json({ error: msg });
    }
  });

  router.get('/shares/:shareId/revoke-plan', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const shareId = String(req.params.shareId || '');
      const share = store.getOwnedShare(user, shareId);
      const outgoingDto = store.toOutgoingShareDto(share);

      res.setHeader('Cache-Control', 'no-store');
      if (share.ownerUserId !== user.id) {
        const plan: RevokeSharePlanDto = {
          share: outgoingDto,
          sourceAvailable: false,
          totalProtectedItems: 0,
          entries: [],
        };
        res.json(plan);
        return;
      }

      const bytes = await store.readVaultBytes(user.id);
      const pwd = store.getUserKdbxPassword(user.id);
      const db = await openKdbxBuffer(bytes, pwd);
      const built = buildShareRevokePlanEntries(db, share.itemType, share.sourceItemId, share.sharedFields);

      const plan: RevokeSharePlanDto = {
        share: outgoingDto,
        sourceAvailable: built.sourceAvailable,
        totalProtectedItems: built.totalProtectedItems,
        entries: built.entries,
      };
      res.json(plan);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Widerruf-Plan konnte nicht erstellt werden';
      res.status(msg.includes('dürfen nur') ? 403 : 400).json({ error: msg });
    }
  });

  router.post('/shares/:shareId/revoke', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const shareId = String(req.params.shareId || '');
      const share = store.getOwnedShare(user, shareId);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const mode = body.mode === 'skip' ? 'skip' : 'rotate';
      const confirmSkipWarning = body.confirmSkipWarning === true;

      res.setHeader('Cache-Control', 'no-store');

      // Load owner's KDBX4 vault to evaluate actually shared protected items
      const isOwner = share.ownerUserId === user.id;
      let db: Awaited<ReturnType<typeof openKdbxBuffer>> | null = null;
      let plan = { sourceAvailable: false, totalProtectedItems: 0, entries: [] as RevokeSharePlanDto['entries'] };
      if (isOwner) {
        const bytes = await store.readVaultBytes(user.id);
        const pwd = store.getUserKdbxPassword(user.id);
        db = await openKdbxBuffer(bytes, pwd);
        plan = buildShareRevokePlanEntries(db, share.itemType, share.sourceItemId, share.sharedFields);
      }

      if (mode === 'skip' || plan.totalProtectedItems === 0 || !db) {
        if (plan.totalProtectedItems > 0 && !confirmSkipWarning) {
          res.status(400).json({
            error:
              'Bitte bestätigen Sie die Sicherheitswarnung ausdrücklich, um die Freigabe ohne Änderung der geteilten geschützten Daten zu widerrufen.',
          });
          return;
        }
        await store.deleteShare(user, shareId);
        const result: RevokeShareResultDto = {
          revoked: true,
          skipped: plan.totalProtectedItems > 0,
          rotatedItemsCount: 0,
          rotatedEntriesCount: 0,
        };
        res.json(result);
        return;
      }

      const rawRotations = Array.isArray(body.rotations) ? body.rotations : [];
      const rotations: RevokeShareEntryRotationInput[] = rawRotations
        .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
        .map((item) => ({
          entryId: String(item.entryId || '').trim(),
          newPassword: typeof item.newPassword === 'string' ? item.newPassword : undefined,
          newTotpSecret: typeof item.newTotpSecret === 'string' ? item.newTotpSecret : undefined,
          clearTotp: Boolean(item.clearTotp),
          customFields: Array.isArray(item.customFields)
            ? item.customFields
                .filter((cf): cf is Record<string, unknown> => Boolean(cf && typeof cf === 'object'))
                .map((cf) => ({
                  key: String(cf.key || '').trim(),
                  newValue: typeof cf.newValue === 'string' ? cf.newValue : '',
                }))
            : undefined,
          newSshKey:
            item.newSshKey && typeof item.newSshKey === 'object'
              ? {
                  attachmentName: String((item.newSshKey as Record<string, unknown>).attachmentName || 'id_ed25519'),
                  privateKeyPem: String((item.newSshKey as Record<string, unknown>).privateKeyPem || ''),
                  publicKey: String((item.newSshKey as Record<string, unknown>).publicKey || ''),
                }
              : undefined,
          newPasskey: parsePasskeyInput(item.newPasskey) || undefined,
          replaceAttachments: Array.isArray(item.replaceAttachments)
            ? item.replaceAttachments
                .filter((rep): rep is Record<string, unknown> => Boolean(rep && typeof rep === 'object'))
                .map((rep) => ({
                  name: String(rep.name || '').trim(),
                  newName: typeof rep.newName === 'string' ? rep.newName.trim() : undefined,
                  contentBase64: typeof rep.contentBase64 === 'string' ? rep.contentBase64 : '',
                }))
            : undefined,
          removeAttachmentNames: Array.isArray(item.removeAttachmentNames)
            ? item.removeAttachmentNames.map((n) => String(n || '').trim()).filter(Boolean)
            : undefined,
        }))
        .filter((r) => r.entryId.length > 0);

      const rotated = await applyShareRevokeRotations(db, plan.entries, rotations);

      if (rotated.rotatedItemsCount < plan.totalProtectedItems && !confirmSkipWarning) {
        res.status(400).json({
          error: `Es wurden ${rotated.rotatedItemsCount} von ${plan.totalProtectedItems} geteilten geschützten Elementen geändert. Ändern Sie alle verbleibenden Elemente oder bestätigen Sie die Warnung zum Überspringen.`,
        });
        return;
      }

      let updatedVault: RevokeShareResultDto['vault'];
      if (rotated.rotatedItemsCount > 0) {
        const nextBytes = await serializeKdbx(db);
        const meta = await store.writeVaultBytes(user.id, nextBytes, false);
        updatedVault = extractVaultData(db, meta.size, meta.updatedAt, meta.etag);
      }

      await store.deleteShare(user, shareId);

      const result: RevokeShareResultDto = {
        revoked: true,
        skipped: rotated.rotatedItemsCount < plan.totalProtectedItems,
        rotatedItemsCount: rotated.rotatedItemsCount,
        rotatedEntriesCount: rotated.rotatedEntriesCount,
        vault: updatedVault,
      };
      res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Freigabe konnte nicht widerrufen werden';
      res.status(msg.includes('dürfen nur') ? 403 : 400).json({ error: msg });
    }
  }));

  router.delete('/shares/:shareId', requireAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const user = req.authUser!;
      const shareId = String(req.params.shareId || '');
      await store.deleteShare(user, shareId);
      res.json({ ok: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Freigabe konnte nicht widerrufen werden';
      res.status(msg.includes('dürfen nur') ? 403 : 400).json({ error: msg });
    }
  });

  router.post('/shares/:shareId/import', requireAuth, withLockedVault(async (req: AuthedRequest, res: Response) => {
    try {
      const recipient = req.authUser!;
      const shareId = String(req.params.shareId || '');
      const auth = store.getAuthorizedShareForRecipient(recipient, shareId);
      if (!auth) {
        res.status(404).json({ error: 'Freigabe nicht gefunden oder kein Zugriff' });
        return;
      }

      const requestedEntryId = typeof req.body?.entryId === 'string' ? req.body.entryId.trim() : undefined;
      const targetFolderId = typeof req.body?.targetFolderId === 'string' ? req.body.targetFolderId.trim() : undefined;
      const newFolderName = typeof req.body?.newFolderName === 'string' ? req.body.newFolderName.trim().slice(0, 64) : undefined;

      // Open owner's KDBX4 file (read-only) and resolve strictly the authorized entry IDs
      const ownerBytes = await store.readVaultBytes(auth.owner.id);
      const ownerPwd = store.getUserKdbxPassword(auth.owner.id);
      const ownerDb = await openKdbxBuffer(ownerBytes, ownerPwd);
      const resolved = resolveKdbxShareSource(
        ownerDb,
        auth.share.itemType,
        auth.share.sourceItemId,
        auth.share.sharedFields
      );
      if (!resolved || resolved.entries.length === 0) {
        res.status(404).json({ error: 'Die freigegebenen Einträge sind im Quelltresor nicht mehr vorhanden' });
        return;
      }

      let entryIdsToImport = resolved.entries.map((e) => e.id);
      if (requestedEntryId) {
        if (!entryIdsToImport.includes(requestedEntryId)) {
          res.status(403).json({ error: 'Dieser Eintrag ist nicht Bestandteil der Freigabe' });
          return;
        }
        entryIdsToImport = [requestedEntryId];
      }

      // Open recipient's own KDBX4 file and perform explicit one-time copy with granular field filter
      const recipientBytes = await store.readVaultBytes(recipient.id);
      const recipientPwd = store.getUserKdbxPassword(recipient.id);
      const recipientDb = await openKdbxBuffer(recipientBytes, recipientPwd);

      const defaultFolderName =
        auth.share.itemType === 'folder' && !requestedEntryId
          ? `Import: ${resolved.label}`
          : 'Freigaben-Import';

      const cloned = await cloneKdbxEntriesIntoTarget(ownerDb, entryIdsToImport, recipientDb, {
        targetFolderId: targetFolderId || undefined,
        newFolderName: newFolderName || (!targetFolderId ? defaultFolderName : undefined),
        sharedFields: auth.share.sharedFields,
      });

      const nextBytes = await serializeKdbx(recipientDb);
      const meta = await store.writeVaultBytes(recipient.id, nextBytes, false);
      const payload = extractVaultData(recipientDb, meta.size, meta.updatedAt, meta.etag);
      const importRecord = await store.recordShareImport(auth.share.id, recipient.id);

      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({
        importedCount: cloned.importedEntryIds.length,
        importedEntryIds: cloned.importedEntryIds,
        targetFolderId: cloned.targetFolderId,
        targetFolderName: cloned.targetFolderName,
        importCount: importRecord.importCount,
        lastImportedAt: importRecord.lastImportedAt,
        vault: payload,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Import fehlgeschlagen' });
    }
  }));

  router.get(
    '/shares/:shareId/entries/:entryId/attachments/:filename',
    requireAuth,
    async (req: AuthedRequest, res: Response) => {
      try {
        const recipient = req.authUser!;
        const shareId = String(req.params.shareId || '');
        const entryId = String(req.params.entryId || '');
        const filename = String(req.params.filename || '');

        const auth = store.getAuthorizedShareForRecipient(recipient, shareId);
        if (!auth) {
          res.status(404).json({ error: 'Freigabe nicht gefunden oder kein Zugriff' });
          return;
        }

        const ownerBytes = await store.readVaultBytes(auth.owner.id);
        const ownerPwd = store.getUserKdbxPassword(auth.owner.id);
        const ownerDb = await openKdbxBuffer(ownerBytes, ownerPwd);
        const resolved = resolveKdbxShareSource(
          ownerDb,
          auth.share.itemType,
          auth.share.sourceItemId,
          auth.share.sharedFields
        );
        const unfilteredEntry = resolved?.unfilteredEntries.find((e) => e.id === entryId);
        if (!resolved || !unfilteredEntry) {
          res.status(403).json({ error: 'Kein Zugriff auf diesen Anhang' });
          return;
        }

        if (!isAttachmentAllowedByShareFields(unfilteredEntry, filename, auth.share.sharedFields)) {
          res.status(403).json({ error: 'Dieser Anhang ist nicht Bestandteil der freigegebenen Felder' });
          return;
        }

        const found = readKdbxAttachmentBytes(ownerDb, entryId, filename);
        if (!found) {
          res.status(404).json({ error: 'Anhang nicht gefunden' });
          return;
        }

        const safeDownloadName = sanitizeAttachmentName(found.name);
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}"`);
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Content-Length', String(found.bytes.byteLength));
        res.send(Buffer.from(found.bytes));
      } catch (err) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'Download fehlgeschlagen' });
      }
    }
  );

  // --- Vault & WebDAV Policy (Admin) ---
  router.get('/system/policy', requireAuth, requireAdmin, (_req: AuthedRequest, res: Response) => {
    res.json({ policy: store.getVaultPolicy() });
  });

  router.put('/system/policy', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const updated = await store.updateVaultPolicy(req.body ?? {});
      res.json({ policy: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Richtlinie konnte nicht gespeichert werden' });
    }
  });

  // --- Database Status, Env-Configured DB Sync & Offline SQL Export (Admin) ---
  router.get('/database/status', requireAuth, requireAdmin, async (_req: AuthedRequest, res: Response) => {
    try {
      const status = await store.getDatabaseStatus();
      res.setHeader('Cache-Control', 'no-store');
      res.json(status);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Datenbankstatus konnte nicht geladen werden' });
    }
  });

  router.post('/database/test', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const body = req.body ?? {};
      if (body.mariadb !== undefined || body.sqlitePath !== undefined) {
        res.status(400).json({
          error: 'Datenbank-Verbindungsdaten werden ausschließlich über Server-Umgebungsvariablen (DB_TYPE, MARIADB_*, SQLITE_PATH) konfiguriert.',
        });
        return;
      }
      const engine = body.engine === 'mariadb' ? 'mariadb' : body.engine === 'sqlite' ? 'sqlite' : null;
      if (!engine) {
        res.status(400).json({ error: 'Ungültiger Datenbanktyp (erwartet: sqlite oder mariadb)' });
        return;
      }
      const result = await store.testDatabaseConnection({ engine });
      res.setHeader('Cache-Control', 'no-store');
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Datenbankverbindung fehlgeschlagen';
      res.status(400).json({ error: message });
    }
  });

  router.post('/database/migrate', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const body = req.body ?? {};
      if (body.mariadb !== undefined || body.sqlitePath !== undefined) {
        res.status(400).json({
          error: 'Datenbank-Verbindungsdaten werden ausschließlich über Server-Umgebungsvariablen (DB_TYPE, MARIADB_*, SQLITE_PATH) konfiguriert.',
        });
        return;
      }
      const targetEngine =
        body.targetEngine === 'mariadb' ? 'mariadb' : body.targetEngine === 'sqlite' ? 'sqlite' : null;
      if (!targetEngine) {
        res.status(400).json({ error: 'Ungültiger Ziel-Datenbanktyp (erwartet: sqlite oder mariadb)' });
        return;
      }
      const result = await store.migrateDatabase({ targetEngine });
      res.setHeader('Cache-Control', 'no-store');
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Datenbank-Synchronisation fehlgeschlagen' });
    }
  });

  router.post('/database/export-sql', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const targetEngine = req.body?.targetEngine === 'mariadb' ? 'mariadb' : 'sqlite';
      const exported = await store.exportDatabaseSql(targetEngine);
      res.setHeader('Content-Type', 'application/sql; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${exported.filename}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      res.send(exported.sql);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'SQL-Export fehlgeschlagen' });
    }
  });

  // --- Vault & WebDAV Object Storage (Local Filesystem <-> S3 <-> External WebDAV, Admin) ---
  const parseStorageBackend = (val: unknown): 'local' | 's3' | 'webdav' | null => {
    if (val === 'local' || val === 's3' || val === 'webdav') return val;
    return null;
  };

  router.get('/storage/status', requireAuth, requireAdmin, async (_req: AuthedRequest, res: Response) => {
    try {
      const status = await store.getStorageStatus();
      res.setHeader('Cache-Control', 'no-store');
      res.json(status);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Speicherstatus konnte nicht geladen werden',
      });
    }
  });

  router.post('/storage/test', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const body = req.body ?? {};
      const backend = parseStorageBackend(body.backend);
      if (!backend) {
        res.status(400).json({ error: 'Ungültiger Speichertyp (erwartet: local, s3 oder webdav)' });
        return;
      }
      const result = await store.testStorageConnection({
        backend,
        s3: body.s3 && typeof body.s3 === 'object' ? body.s3 : undefined,
        webdav: body.webdav && typeof body.webdav === 'object' ? body.webdav : undefined,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Speicherverbindung fehlgeschlagen',
      });
    }
  });

  router.put('/storage/config', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const body = req.body ?? {};
      const activeBackend = parseStorageBackend(body.activeBackend) ?? undefined;
      const status = await store.updateStorageConfig({
        activeBackend,
        s3: body.s3 && typeof body.s3 === 'object' ? body.s3 : undefined,
        webdav: body.webdav && typeof body.webdav === 'object' ? body.webdav : undefined,
        clearSecretAccessKey: body.clearSecretAccessKey === true,
        clearWebdavPassword: body.clearWebdavPassword === true,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json(status);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Speicherkonfiguration konnte nicht gespeichert werden',
      });
    }
  });

  router.post('/storage/migrate', requireAuth, requireAdmin, async (req: AuthedRequest, res: Response) => {
    try {
      const body = req.body ?? {};
      const targetBackend = parseStorageBackend(body.targetBackend);
      if (!targetBackend) {
        res.status(400).json({ error: 'Ungültiger Ziel-Speichertyp (erwartet: local, s3 oder webdav)' });
        return;
      }
      const result = await store.migrateStorage({
        targetBackend,
        s3: body.s3 && typeof body.s3 === 'object' ? body.s3 : undefined,
        webdav: body.webdav && typeof body.webdav === 'object' ? body.webdav : undefined,
        switchActive: body.switchActive !== false,
        deleteSource: body.deleteSource === true,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Speicher-Migration fehlgeschlagen',
      });
    }
  });

  return router;
}
