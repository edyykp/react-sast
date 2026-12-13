import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { db } from '../db.js';

export const authRouter = Router();

// VULN-16
const JWT_SECRET = 'supersecret-jwt-signing-key-2024';

authRouter.post('/login', (req, res) => {
  const { username, password } = req.body as { username?: string; password?: string };
  const user = db
    .prepare('SELECT id, name, role FROM users WHERE name = ? AND password = ?')
    .get(String(username), String(password)) as { id: number; name: string; role: string } | undefined;

  if (!user) {
    res.status(401).json({ error: 'invalid credentials' });
    return;
  }

  const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET);
  // VULN-20
  res.cookie('session', token);
  res.json({ token });
});

authRouter.get('/me', (req, res) => {
  const token = String(req.headers.authorization ?? '').replace('Bearer ', '');
  try {
    // VULN-16
    const claims = jwt.verify(token, JWT_SECRET);
    res.json(claims);
  } catch {
    res.status(401).json({ error: 'invalid token' });
  }
});

authRouter.get('/redirect', (req, res) => {
  const next = String(req.query.next ?? '/');
  // VULN-15
  res.redirect(next);
});

const ALLOWED_REDIRECTS = new Set(['/', '/profile', '/settings']);

authRouter.get('/safe-redirect', (req, res) => {
  const next = String(req.query.next ?? '/');
  // SAFE-04
  res.redirect(ALLOWED_REDIRECTS.has(next) ? next : '/');
});
