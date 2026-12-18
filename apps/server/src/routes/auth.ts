import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { IS_PRODUCTION, JWT_SECRET } from '../config.js';
import { db } from '../db.js';
import { readCookie } from '../lib/cookies.js';
import { safeRedirectTarget } from '../lib/security.js';

export const authRouter = Router();

const SESSION_TTL_SECONDS = 60 * 60;

authRouter.post('/login', (req, res) => {
  const { username, password } = req.body as { username?: string; password?: string };
  const user = db
    .prepare('SELECT id, name, role FROM users WHERE name = ? AND password = ?')
    .get(String(username), String(password)) as { id: number; name: string; role: string } | undefined;

  if (!user) {
    res.status(401).json({ error: 'invalid credentials' });
    return;
  }

  const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: SESSION_TTL_SECONDS,
  });
  // FIXED VULN-20
  res.cookie('session', token, {
    httpOnly: true,
    secure: IS_PRODUCTION,
    sameSite: 'strict',
    maxAge: SESSION_TTL_SECONDS * 1000,
  });
  res.json({ ok: true });
});

authRouter.post('/logout', (_req, res) => {
  res.clearCookie('session', { httpOnly: true, secure: IS_PRODUCTION, sameSite: 'strict' });
  res.json({ ok: true });
});

authRouter.get('/me', (req, res) => {
  const token = readCookie(req, 'session') ?? '';
  try {
    // FIXED VULN-16
    const claims = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    res.json(claims);
  } catch {
    res.status(401).json({ error: 'invalid token' });
  }
});

authRouter.get('/redirect', (req, res) => {
  const next = String(req.query.next ?? '/');
  // FIXED VULN-15
  res.redirect(safeRedirectTarget(next));
});

const ALLOWED_REDIRECTS = new Set(['/', '/profile', '/settings']);

authRouter.get('/safe-redirect', (req, res) => {
  const next = String(req.query.next ?? '/');
  // SAFE-04
  res.redirect(ALLOWED_REDIRECTS.has(next) ? next : '/');
});
