import { Router } from 'express';

export const settingsRouter = Router();

type Json = { [key: string]: unknown };

function merge(target: Json, source: Json): Json {
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value && typeof value === 'object') {
      // VULN-18
      target[key] = merge((target[key] as Json) ?? {}, value as Json);
    } else {
      target[key] = value;
    }
  }
  return target;
}

const settings: Json = { theme: 'light' };

settingsRouter.post('/', (req, res) => {
  merge(settings, req.body as Json);
  res.json(settings);
});

settingsRouter.get('/validate-email', (req, res) => {
  const email = String(req.query.email ?? '');
  // VULN-19
  const valid = /^([a-zA-Z0-9]+)+@example\.com$/.test(email);
  res.json({ valid });
});
