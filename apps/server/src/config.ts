import { randomBytes } from 'node:crypto';

export const IS_PRODUCTION = process.env.NODE_ENV === 'production';

const list = (value: string | undefined, fallback: string): string[] =>
  (value ?? fallback)
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);

export const ALLOWED_ORIGINS = list(process.env.ALLOWED_ORIGINS, 'http://localhost:5173');
export const ALLOWED_FETCH_HOSTS = list(process.env.ALLOWED_FETCH_HOSTS, 'example.com,api.github.com');

// FIXED VULN-16: the signing key comes from the environment. Outside production a random per-process
// key is used so the app still starts; in production a missing key is a hard error.
function loadJwtSecret(): string {
  const secret = process.env.JWT_SECRET;
  if (secret && secret.length >= 32) return secret;
  if (IS_PRODUCTION) throw new Error('JWT_SECRET must be set (at least 32 characters) in production');
  console.warn('JWT_SECRET not set; using a random key for this process (sessions reset on restart)');
  return randomBytes(32).toString('hex');
}

export const JWT_SECRET = loadJwtSecret();
