import cors from 'cors';
import express from 'express';
import { rateLimit } from 'express-rate-limit';
import helmet from 'helmet';
import { ALLOWED_ORIGINS } from './config.js';
import { authRouter } from './routes/auth.js';
import { commentsRouter } from './routes/comments.js';
import { settingsRouter } from './routes/settings.js';
import { toolsRouter } from './routes/tools.js';
import { usersRouter } from './routes/users.js';

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  // The API returns JSON only, so the strictest possible CSP applies.
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"], formAction: ["'none'"], baseUri: ["'none'"] },
      },
    }),
  );
  app.use((_req, res, next) => {
    res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  // FIXED VULN-17
  app.use(cors({ origin: ALLOWED_ORIGINS, credentials: true }));
  app.use(express.json({ limit: '100kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.use(rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: 'draft-8', legacyHeaders: false }));

  app.use('/api/auth', authRouter);
  app.use('/api/comments', commentsRouter);
  app.use('/api/settings', settingsRouter);
  app.use('/api/tools', toolsRouter);
  app.use('/api/users', usersRouter);

  // Express' built-in 404 page sets its own, weaker Content-Security-Policy; answer with JSON instead.
  app.use((_req, res) => {
    res.status(404).json({ error: 'not found' });
  });

  return app;
}
