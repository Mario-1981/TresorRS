import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createApiRouter } from './server/routes.ts';
import { store } from './server/store.ts';
import { createWebDavRouter } from './server/webdav.ts';

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

async function startServer() {
  await store.init();

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  // Block sensitive dotfiles, VCS metadata (.git, .env, .hg, .svn), and production source maps
  app.use((req, res, next) => {
    const reqPath = (req.path || '').toLowerCase();
    if (
      /(?:^|\/)\.(?:git|env|hg|svn|htaccess|htpasswd|ds_store)(?:\/|$|\.)/.test(reqPath) ||
      (IS_PROD && reqPath.endsWith('.map'))
    ) {
      res.status(404).send('Not Found');
      return;
    }
    next();
  });

  // Security headers (strict CSP + Clickjacking protection in production; iframe-compatible in dev preview)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    if (IS_PROD) {
      const frameAncestors = process.env.FRAME_ANCESTORS?.trim() || "'none'";
      if (frameAncestors === "'none'") {
        res.setHeader('X-Frame-Options', 'DENY');
      } else if (frameAncestors === "'self'") {
        res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      }
      res.setHeader(
        'Content-Security-Policy',
        [
          "default-src 'self'",
          "script-src 'self'",
          "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
          "font-src 'self' https://fonts.gstatic.com data:",
          "img-src 'self' data: blob:",
          "connect-src 'self'",
          "object-src 'none'",
          "base-uri 'self'",
          "form-action 'self'",
          `frame-ancestors ${frameAncestors}`,
        ].join('; ')
      );
      const proto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim().toLowerCase();
      if (proto === 'https' || req.secure) {
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      }
    }
    next();
  });

  // Mount WebDAV BEFORE express.json() so raw binary KDBX4 uploads & XML PROPFIND stay intact
  app.use('/webdav', createWebDavRouter());

  // Mount JSON API routes (28mb limit supports base64-encoded .kdbx imports up to 20 MB; strict caps enforced per route)
  app.use('/api', express.json({ limit: '28mb' }), createApiRouter());

  const httpServer = http.createServer(app);

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir, { dotfiles: 'deny' }));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build fehlt');
      }
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`TresorRS server listening on http://0.0.0.0:${PORT}`);
  });

  const shutdown = (signal: string) => {
    console.log(`Received ${signal}, shutting down TresorRS gracefully...`);
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
