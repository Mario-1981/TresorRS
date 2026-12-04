import express, { type Request, type Response } from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import { openKdbxBuffer, validateKdbx4Magic } from './kdbx.ts';
import { store } from './store.ts';
import type { UserRecord } from './types.ts';

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function parseBasicAuth(authHeader: string | undefined): { username: string; secret: string } | null {
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return null;
  }
  try {
    const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep < 1) return null;
    return {
      username: decoded.slice(0, sep),
      secret: decoded.slice(sep + 1),
    };
  } catch {
    return null;
  }
}

function setDavHeaders(res: Response): void {
  res.setHeader('DAV', '1, 2');
  res.setHeader('MS-Author-Via', 'DAV');
  res.setHeader('Allow', 'OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MOVE, LOCK, UNLOCK');
}

function requireWebDavUser(req: Request, res: Response, routeUsername: string): UserRecord | null {
  const creds = parseBasicAuth(req.headers.authorization);
  if (!creds) {
    res.setHeader('WWW-Authenticate', 'Basic realm="TresorRS WebDAV (KDBX4)", charset="UTF-8"');
    res.status(401).send('Authentifizierung erforderlich');
    return null;
  }

  const user = store.verifyWebDavCredentials(creds.username, creds.secret);
  if (!user) {
    res.setHeader('WWW-Authenticate', 'Basic realm="TresorRS WebDAV (KDBX4)", charset="UTF-8"');
    res.status(401).send('Ungültige WebDAV-Zugangsdaten');
    return null;
  }

  if (user.username.toLowerCase() !== routeUsername.toLowerCase()) {
    res.status(403).send('Zugriff auf fremden Tresor verweigert');
    return null;
  }

  return user;
}

export function createWebDavRouter(): express.Router {
  const router = express.Router();

  // Accept raw binary KDBX payloads up to 10 MB
  router.use(
    express.raw({
      type: () => true,
      limit: '10mb',
    })
  );

  // Match /webdav/:username and /webdav/:username/:filename
  router.all(['/:username', '/:username/', '/:username/:filename'], async (req: Request, res: Response) => {
    setDavHeaders(res);
    const routeUsername = String(req.params.username || '').trim();
    const filename = req.params.filename ? String(req.params.filename) : '';
    const method = req.method.toUpperCase();

    if (method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    const user = requireWebDavUser(req, res, routeUsername);
    if (!user) return;

    const baseHref = `/webdav/${encodeURIComponent(user.username)}`;
    const vaultHref = `${baseHref}/vault.kdbx`;

    try {
      if (method === 'PROPFIND') {
        const depth = String(req.headers.depth ?? '1');
        const lastModHttp = new Date(user.vaultUpdatedAt).toUTCString();
        const isRootCollection = !filename;

        if (!isRootCollection && filename !== 'vault.kdbx') {
          // Check if a temporary staging file exists (used by KeePassXC/KeePass2 atomic save)
          try {
            const stagingPath = store.getSafeStagingPath(user.id, filename);
            const stat = await fs.stat(stagingPath);
            const xml = `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>${escapeXml(`${baseHref}/${encodeURIComponent(filename)}`)}</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>${escapeXml(filename)}</D:displayname>
        <D:resourcetype/>
        <D:getcontentlength>${stat.size}</D:getcontentlength>
        <D:getlastmodified>${escapeXml(stat.mtime.toUTCString())}</D:getlastmodified>
        <D:getcontenttype>application/octet-stream</D:getcontenttype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>`;
            res.status(207).type('application/xml; charset=utf-8').send(xml);
            return;
          } catch {
            res.status(404).send('Ressource nicht gefunden');
            return;
          }
        }

        const responses: string[] = [];
        if (isRootCollection) {
          responses.push(`  <D:response>
    <D:href>${escapeXml(`${baseHref}/`)}</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>${escapeXml(user.username)}</D:displayname>
        <D:resourcetype><D:collection/></D:resourcetype>
        <D:getlastmodified>${escapeXml(lastModHttp)}</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>`);
        }

        if (!isRootCollection || depth !== '0') {
          responses.push(`  <D:response>
    <D:href>${escapeXml(vaultHref)}</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>vault.kdbx</D:displayname>
        <D:resourcetype/>
        <D:getcontentlength>${user.vaultSizeBytes}</D:getcontentlength>
        <D:getlastmodified>${escapeXml(lastModHttp)}</D:getlastmodified>
        <D:getetag>${escapeXml(user.vaultEtag)}</D:getetag>
        <D:getcontenttype>application/x-keepass2</D:getcontenttype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>`);
        }

        const xml = `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
${responses.join('\n')}
</D:multistatus>`;
        res.status(207).type('application/xml; charset=utf-8').send(xml);
        return;
      }

      if (method === 'GET' || method === 'HEAD') {
        if (!filename || filename === 'vault.kdbx') {
          const bytes = await store.readVaultBytes(user.id);
          res.setHeader('Content-Type', 'application/x-keepass2');
          res.setHeader('Content-Length', String(bytes.byteLength));
          res.setHeader('ETag', user.vaultEtag);
          res.setHeader('Last-Modified', new Date(user.vaultUpdatedAt).toUTCString());
          res.setHeader('Cache-Control', 'no-store');
          if (method === 'HEAD') {
            res.status(200).end();
          } else {
            res.status(200).send(Buffer.from(bytes));
          }
          return;
        }

        // Allow reading temp staging file if present
        try {
          const stagingPath = store.getSafeStagingPath(user.id, filename);
          const buf = await fs.readFile(stagingPath);
          res.setHeader('Content-Type', 'application/octet-stream');
          res.setHeader('Content-Length', String(buf.byteLength));
          if (method === 'HEAD') {
            res.status(200).end();
          } else {
            res.status(200).send(buf);
          }
          return;
        } catch {
          res.status(404).send('Datei nicht gefunden');
          return;
        }
      }

      if (method === 'PUT') {
        const rawBody = Buffer.isBuffer(req.body) ? new Uint8Array(req.body) : new Uint8Array(0);
        if (rawBody.byteLength === 0) {
          res.status(400).send('Leerer KDBX4-Payload');
          return;
        }

        if (!filename || filename === 'vault.kdbx') {
          const check = validateKdbx4Magic(rawBody);
          if (!check.valid) {
            res.status(422).send(check.reason || 'Ungültige KDBX4-Datei');
            return;
          }
          // Verify decryptability with the user's auto-generated KDBX4 password so web UI remains consistent
          const kdbxPassword = store.getUserKdbxPassword(user.id);
          try {
            await openKdbxBuffer(rawBody, kdbxPassword);
          } catch {
            res.status(409).send('KDBX4-Datei konnte nicht mit dem verwalteten Tresor-Passwort entschlüsselt werden');
            return;
          }

          const meta = await store.writeVaultBytes(user.id, rawBody, true);
          res.setHeader('ETag', meta.etag);
          res.status(204).end();
          return;
        }

        // Atomic sync temp file upload (e.g. vault.kdbx.tmp used by KeePassXC / KeePass 2)
        const stagingPath = store.getSafeStagingPath(user.id, filename);
        await fs.mkdir(path.dirname(stagingPath), { recursive: true });
        await fs.writeFile(stagingPath, rawBody, { mode: 0o600 });
        res.status(201).end();
        return;
      }

      if (method === 'MOVE') {
        const destHeader = String(req.headers.destination || '');
        if (!filename || !destHeader) {
          res.status(400).send('Ungültige MOVE-Anfrage');
          return;
        }
        let destPath = destHeader;
        try {
          if (destHeader.startsWith('http://') || destHeader.startsWith('https://')) {
            destPath = new URL(destHeader).pathname;
          }
        } catch {
          res.status(400).send('Ungültiges Destination-Ziel');
          return;
        }

        if (destPath.endsWith(`/${user.username}/vault.kdbx`) || destPath.endsWith('/vault.kdbx')) {
          const stagingPath = store.getSafeStagingPath(user.id, filename);
          const buf = new Uint8Array(await fs.readFile(stagingPath));
          const check = validateKdbx4Magic(buf);
          if (!check.valid) {
            res.status(422).send(check.reason || 'Ungültige KDBX4-Datei');
            return;
          }
          const kdbxPassword = store.getUserKdbxPassword(user.id);
          try {
            await openKdbxBuffer(buf, kdbxPassword);
          } catch {
            res.status(409).send('KDBX4-Passwort stimmt nicht mit verwaltetem Schlüssel überein');
            return;
          }
          const meta = await store.writeVaultBytes(user.id, buf, true);
          await fs.unlink(stagingPath).catch(() => undefined);
          res.setHeader('ETag', meta.etag);
          res.status(204).end();
          return;
        }

        res.status(403).send('Zielpfad nicht zulässig');
        return;
      }

      if (method === 'DELETE') {
        if (!filename || filename === 'vault.kdbx') {
          // KeePass2 sometimes issues DELETE before MOVE; acknowledge without destroying active vault
          res.status(204).end();
          return;
        }
        const stagingPath = store.getSafeStagingPath(user.id, filename);
        await fs.unlink(stagingPath).catch(() => undefined);
        res.status(204).end();
        return;
      }

      if (method === 'LOCK') {
        const lock = store.acquireWebDavLock(user.username, user.displayName);
        res.setHeader('Lock-Token', `<${lock.token}>`);
        const xml = `<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:">
  <D:lockdiscovery>
    <D:activelock>
      <D:locktype><D:write/></D:locktype>
      <D:lockscope><D:exclusive/></D:lockscope>
      <D:depth>0</D:depth>
      <D:owner>${escapeXml(lock.owner)}</D:owner>
      <D:timeout>Second-300</D:timeout>
      <D:locktoken><D:href>${escapeXml(lock.token)}</D:href></D:locktoken>
    </D:activelock>
  </D:lockdiscovery>
</D:prop>`;
        res.status(200).type('application/xml; charset=utf-8').send(xml);
        return;
      }

      if (method === 'UNLOCK') {
        const lockToken = req.headers['lock-token'] ? String(req.headers['lock-token']) : undefined;
        store.releaseWebDavLock(user.username, lockToken);
        res.status(204).end();
        return;
      }

      res.status(405).send('WebDAV-Methode nicht unterstützt');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'WebDAV-Verarbeitungsfehler';
      res.status(500).send(message);
    }
  });

  return router;
}
