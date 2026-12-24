import express, { type Request, type Response } from 'express';
import { validateKdbx4Magic } from './kdbx.ts';
import { getClientIp, SlidingWindowRateLimiter } from './security.ts';
import { store } from './store.ts';
import type { UserRecord } from './types.ts';

const webdavAuthFailLimiter = new SlidingWindowRateLimiter({
  maxHits: 20,
  windowMs: 15 * 60 * 1000,
});

function xmlEscape(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function parseBasicAuth(req: Request): { username: string; password: string } | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Basic ')) {
    return null;
  }
  try {
    const decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx < 0) return null;
    return {
      username: decoded.slice(0, idx),
      password: decoded.slice(idx + 1),
    };
  } catch {
    return null;
  }
}

function sendUnauthorized(res: Response): void {
  res.setHeader('WWW-Authenticate', 'Basic realm="TresorRS WebDAV KDBX4", charset="UTF-8"');
  res.status(401).send('Authentifizierung erforderlich');
}

function isVaultFilename(filename: string): boolean {
  const lower = filename.toLowerCase();
  return lower === 'vault.kdbx';
}

function isAllowedStagingFilename(filename: string): boolean {
  // KeePassXC / KeePass 2 atomic save writes temporary files like vault.kdbx.tmp, vault.kdbx.tmp.abc, ~vault.kdbx
  return /^[a-zA-Z0-9._~-]{1,120}$/.test(filename) && !filename.includes('..');
}

function parseRequestPath(req: Request): { username: string; filename: string } | null {
  const rawPath = req.path.replace(/^\/+|\/+$/g, '');
  if (!rawPath) return null;
  let segments: string[];
  try {
    segments = rawPath.split('/').map((s) => decodeURIComponent(s));
  } catch {
    return null;
  }
  if (segments.some((s) => !s || s === '.' || s === '..' || s.includes('/') || s.includes('\\') || s.includes('\0'))) {
    return null;
  }
  if (segments.length === 1) {
    return { username: segments[0], filename: '' };
  }
  if (segments.length === 2) {
    return { username: segments[0], filename: segments[1] };
  }
  return null;
}

function renderPropfindXml(items: Array<{ href: string; isCollection: boolean; size?: number; etag?: string; lastModified?: string; contentType?: string }>): string {
  const responses = items
    .map((item) => {
      const resourceType = item.isCollection ? '<D:resourcetype><D:collection/></D:resourcetype>' : '<D:resourcetype/>';
      const contentLength = item.size !== undefined ? `<D:getcontentlength>${item.size}</D:getcontentlength>` : '';
      const etag = item.etag ? `<D:getetag>"${xmlEscape(item.etag)}"</D:getetag>` : '';
      const lastMod = item.lastModified ? `<D:getlastmodified>${xmlEscape(item.lastModified)}</D:getlastmodified>` : '';
      const ctype = item.contentType ? `<D:getcontenttype>${xmlEscape(item.contentType)}</D:getcontenttype>` : '';
      return `<D:response>
  <D:href>${xmlEscape(item.href)}</D:href>
  <D:propstat>
    <D:prop>
      ${resourceType}
      ${contentLength}
      ${etag}
      ${lastMod}
      ${ctype}
    </D:prop>
    <D:status>HTTP/1.1 200 OK</D:status>
  </D:propstat>
</D:response>`;
    })
    .join('\n');

  return `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
${responses}
</D:multistatus>`;
}

async function handlePropfind(req: Request, res: Response, user: UserRecord, filename: string): Promise<void> {
  const baseHref = `/webdav/${encodeURIComponent(user.username)}`;
  const vaultHref = `${baseHref}/vault.kdbx`;
  const lastMod = new Date(user.vaultUpdatedAt).toUTCString();
  const depth = String(req.headers.depth ?? '1');

  if (!filename) {
    const items: Array<{ href: string; isCollection: boolean; size?: number; etag?: string; lastModified?: string; contentType?: string }> = [
      { href: `${baseHref}/`, isCollection: true, lastModified: lastMod },
    ];
    if (depth !== '0') {
      items.push({
        href: vaultHref,
        isCollection: false,
        size: user.vaultSizeBytes,
        etag: user.vaultEtag,
        lastModified: lastMod,
        contentType: 'application/x-keepass2',
      });
    }
    res.status(207).setHeader('Content-Type', 'application/xml; charset=utf-8').send(renderPropfindXml(items));
    return;
  }

  if (isVaultFilename(filename)) {
    res
      .status(207)
      .setHeader('Content-Type', 'application/xml; charset=utf-8')
      .send(
        renderPropfindXml([
          {
            href: vaultHref,
            isCollection: false,
            size: user.vaultSizeBytes,
            etag: user.vaultEtag,
            lastModified: lastMod,
            contentType: 'application/x-keepass2',
          },
        ])
      );
    return;
  }

  if (isAllowedStagingFilename(filename)) {
    try {
      const st = await store.statStagingFile(user.id, filename);
      if (st) {
        res
          .status(207)
          .setHeader('Content-Type', 'application/xml; charset=utf-8')
          .send(
            renderPropfindXml([
              {
                href: `${baseHref}/${encodeURIComponent(filename)}`,
                isCollection: false,
                size: st.size,
                lastModified: st.mtime.toUTCString(),
                contentType: 'application/octet-stream',
              },
            ])
          );
        return;
      }
    } catch {
      // Fall through to 404
    }
  }

  res.status(404).send('Ressource nicht gefunden');
}

export function createWebDavRouter(): express.Router {
  const router = express.Router();

  // Raw binary parser for WebDAV PUT payloads (up to 32 MB KDBX4 files)
  router.use(express.raw({ type: () => true, limit: '32mb' }));

  router.all('*', async (req: Request, res: Response) => {
    const method = req.method.toUpperCase();

    res.setHeader('DAV', '1, 2');
    res.setHeader('MS-Author-Via', 'DAV');
    res.setHeader('Allow', 'OPTIONS, GET, HEAD, PUT, PROPFIND, LOCK, UNLOCK, MOVE, DELETE');

    if (method === 'OPTIONS') {
      res.status(200).end();
      return;
    }

    const parsed = parseRequestPath(req);
    if (!parsed) {
      sendUnauthorized(res);
      return;
    }

    const creds = parseBasicAuth(req);
    if (!creds) {
      sendUnauthorized(res);
      return;
    }

    const rateKey = `${getClientIp(req)}|${creds.username.trim().toLowerCase()}`;
    const rateState = webdavAuthFailLimiter.check(rateKey);
    if (!rateState.allowed) {
      res.setHeader('Retry-After', String(rateState.retryAfterSeconds));
      res.status(429).send('Zu viele fehlgeschlagene WebDAV-Anmeldeversuche. Bitte später erneut versuchen.');
      return;
    }

    const user = store.verifyWebDavCredentials(creds.username, creds.password);
    if (!user) {
      webdavAuthFailLimiter.record(rateKey);
      sendUnauthorized(res);
      return;
    }
    webdavAuthFailLimiter.reset(rateKey);

    // Strict per-user isolation: authenticated user may only access their own /webdav/:username/* namespace
    if (user.username.toLowerCase() !== parsed.username.toLowerCase()) {
      res.status(403).send('Zugriff verweigert: Benutzer dürfen nur ihre eigene KDBX4-Datei synchronisieren');
      return;
    }

    const filename = parsed.filename;

    try {
      if (method === 'PROPFIND') {
        await handlePropfind(req, res, user, filename);
        return;
      }

      if (method === 'GET' || method === 'HEAD') {
        if (isVaultFilename(filename)) {
          const bytes = await store.readVaultBytes(user.id);
          res.setHeader('Content-Type', 'application/x-keepass2');
          res.setHeader('Content-Length', String(bytes.byteLength));
          res.setHeader('ETag', `"${user.vaultEtag}"`);
          res.setHeader('Last-Modified', new Date(user.vaultUpdatedAt).toUTCString());
          res.setHeader('Cache-Control', 'no-store');
          if (method === 'HEAD') {
            res.status(200).end();
            return;
          }
          res.status(200).send(Buffer.from(bytes));
          return;
        }

        if (filename && isAllowedStagingFilename(filename)) {
          const data = await store.readStagingFile(user.id, filename);
          if (!data) {
            res.status(404).send('Datei nicht gefunden');
            return;
          }
          res.setHeader('Content-Type', 'application/octet-stream');
          res.setHeader('Content-Length', String(data.byteLength));
          if (method === 'HEAD') {
            res.status(200).end();
            return;
          }
          res.status(200).send(Buffer.from(data));
          return;
        }

        res.status(404).send('Datei nicht gefunden');
        return;
      }

      if (method === 'PUT') {
        const bodyBuf = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        const bytes = new Uint8Array(bodyBuf.buffer, bodyBuf.byteOffset, bodyBuf.byteLength);

        if (isVaultFilename(filename)) {
          if (!validateKdbx4Magic(bytes)) {
            res.status(400).send('Ungültige KDBX4-Signatur: Upload abgelehnt');
            return;
          }
          const result = await store.withUserVaultLock(user.id, async () => {
            const latestUser = store.getUserById(user.id) || user;
            const ifMatch = req.headers['if-match'];
            if (ifMatch && typeof ifMatch === 'string' && ifMatch !== '*') {
              const cleanTag = ifMatch.replace(/"/g, '').trim();
              if (cleanTag && cleanTag !== latestUser.vaultEtag) {
                return { conflict: true as const };
              }
            }
            const meta = await store.writeVaultBytes(user.id, bytes, true);
            return { conflict: false as const, meta };
          });
          if (result.conflict) {
            res.status(412).send('Precondition Failed: ETag stimmt nicht überein (Konflikt)');
            return;
          }
          res.setHeader('ETag', `"${result.meta.etag}"`);
          res.setHeader('Last-Modified', new Date(result.meta.updatedAt).toUTCString());
          res.status(204).end();
          return;
        }

        // Support KeePassXC / KeePass 2 atomic save staging files (local or S3)
        if (filename && isAllowedStagingFilename(filename)) {
          await store.writeStagingFile(user.id, filename, bytes);
          res.status(201).end();
          return;
        }

        res.status(400).send('Unzulässiger WebDAV-Dateiname');
        return;
      }

      if (method === 'MOVE') {
        const destination = String(req.headers.destination || '');
        if (!destination || !filename || !isAllowedStagingFilename(filename)) {
          res.status(400).send('Ungültige MOVE-Anfrage');
          return;
        }
        let destPath = destination;
        try {
          destPath = new URL(destination).pathname;
        } catch {
          // relative path
        }
        let decodedDest: string;
        try {
          decodedDest = decodeURIComponent(destPath);
        } catch {
          res.status(400).send('Ungültiger MOVE-Zielpfad');
          return;
        }
        const expectedDest = `/webdav/${user.username}/vault.kdbx`.toLowerCase();
        if (decodedDest.toLowerCase() !== expectedDest) {
          res.status(403).send('MOVE ist nur auf die eigene vault.kdbx erlaubt');
          return;
        }

        const moveResult = await store.withUserVaultLock(user.id, async () => {
          const stagedBuf = await store.readStagingFile(user.id, filename);
          if (!stagedBuf) {
            return { status: 404 as const };
          }
          if (!validateKdbx4Magic(stagedBuf)) {
            return { status: 400 as const };
          }
          const meta = await store.writeVaultBytes(user.id, stagedBuf, true);
          await store.deleteStagingFile(user.id, filename).catch(() => undefined);
          return { status: 204 as const, meta };
        });
        if (moveResult.status === 404) {
          res.status(404).send('Staging-Datei nicht gefunden');
          return;
        }
        if (moveResult.status === 400) {
          res.status(400).send('Ungültige KDBX4-Signatur in Staging-Datei');
          return;
        }
        res.setHeader('ETag', `"${moveResult.meta.etag}"`);
        res.status(204).end();
        return;
      }

      if (method === 'DELETE') {
        if (isVaultFilename(filename)) {
          res.status(405).send('Direktes Löschen der Haupt-KDBX4-Datei über WebDAV ist gesperrt');
          return;
        }
        if (filename && isAllowedStagingFilename(filename)) {
          await store.deleteStagingFile(user.id, filename);
          res.status(204).end();
          return;
        }
        res.status(404).end();
        return;
      }

      if (method === 'LOCK') {
        const lock = store.acquireWebDavLock(user.username, user.displayName);
        res.setHeader('Lock-Token', `<${lock.token}>`);
        res.setHeader('Content-Type', 'application/xml; charset=utf-8');
        res.status(200).send(`<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:">
  <D:lockdiscovery>
    <D:activelock>
      <D:locktype><D:write/></D:locktype>
      <D:lockscope><D:exclusive/></D:lockscope>
      <D:depth>0</D:depth>
      <D:owner>${xmlEscape(lock.owner)}</D:owner>
      <D:timeout>Second-300</D:timeout>
      <D:locktoken><D:href>${xmlEscape(lock.token)}</D:href></D:locktoken>
    </D:activelock>
  </D:lockdiscovery>
</D:prop>`);
        return;
      }

      if (method === 'UNLOCK') {
        const token = typeof req.headers['lock-token'] === 'string' ? req.headers['lock-token'] : undefined;
        store.releaseWebDavLock(user.username, token);
        res.status(204).end();
        return;
      }

      res.status(405).send('WebDAV-Methode nicht unterstützt');
    } catch (err) {
      res.status(500).send(err instanceof Error ? err.message : 'WebDAV-Fehler');
    }
  });

  return router;
}
