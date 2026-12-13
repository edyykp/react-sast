import { Router } from 'express';
import { db } from '../db.js';

export const usersRouter = Router();

usersRouter.get('/search', (req, res) => {
  const name = String(req.query.name ?? '');
  // VULN-11
  const rows = db.prepare("SELECT id, name, role FROM users WHERE name = '" + name + "'").all();
  res.json(rows);
});

usersRouter.get('/by-name', (req, res) => {
  const name = String(req.query.name ?? '');
  // SAFE-03
  const rows = db.prepare('SELECT id, name, role FROM users WHERE name = ?').all(name);
  res.json(rows);
});
