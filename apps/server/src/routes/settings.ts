import { Router } from 'express';
import { isValidEmail } from '../lib/security.js';

export const settingsRouter = Router();

// Only these keys can be changed, each with its own validator. Unknown keys (including __proto__,
// constructor and prototype) are ignored, so no user-controlled property name is ever written.
const SETTINGS_SCHEMA = {
  theme: (value: unknown) => value === 'light' || value === 'dark',
  language: (value: unknown) => typeof value === 'string' && /^[a-z]{2}$/.test(value),
  notifications: (value: unknown) => typeof value === 'boolean',
};

const settings: { theme: unknown; language: unknown; notifications: unknown } = {
  theme: 'light',
  language: 'en',
  notifications: true,
};

settingsRouter.post('/', (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  // FIXED VULN-18
  if (Object.hasOwn(body, 'theme') && SETTINGS_SCHEMA.theme(body.theme)) settings.theme = body.theme;
  if (Object.hasOwn(body, 'language') && SETTINGS_SCHEMA.language(body.language)) settings.language = body.language;
  if (Object.hasOwn(body, 'notifications') && SETTINGS_SCHEMA.notifications(body.notifications)) {
    settings.notifications = body.notifications;
  }
  res.json(settings);
});

settingsRouter.get('/validate-email', (req, res) => {
  const email = String(req.query.email ?? '');
  // FIXED VULN-19
  const valid = isValidEmail(email);
  res.json({ valid });
});
