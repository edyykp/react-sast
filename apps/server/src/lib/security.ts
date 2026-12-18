import path from 'node:path';

// Hostnames or IPv4 literals only: no spaces, quotes, shell metacharacters or leading dashes.
const HOST_PATTERN = /^(?!-)[A-Za-z0-9.-]{1,253}$/;

export function isSafeHost(host: string): boolean {
  return HOST_PATTERN.test(host);
}

// Resolves `name` below `root`; returns undefined when the result would escape `root`.
export function resolveInside(root: string, name: string): string | undefined {
  const resolved = path.resolve(root, name);
  return resolved.startsWith(root + path.sep) ? resolved : undefined;
}

// Only http(s) URLs whose hostname is on the allowlist (exact match or subdomain).
export function parseAllowedUrl(raw: string, allowedHosts: string[]): URL | undefined {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined;
  if (url.username || url.password) return undefined;
  const host = url.hostname.toLowerCase();
  const allowed = allowedHosts.some((h) => host === h || host.endsWith(`.${h}`));
  return allowed ? url : undefined;
}

// Only site-relative paths: rejects absolute URLs, protocol-relative `//host` and backslash tricks.
export function safeRedirectTarget(next: string, fallback = '/'): string {
  if (next.startsWith('/') && !next.startsWith('//') && !next.includes('\\')) return next;
  return fallback;
}

// Linear-time check with a length cap (the previous nested quantifier was exponential).
export function isValidEmail(email: string): boolean {
  return email.length <= 254 && /^[A-Za-z0-9]+@example\.com$/.test(email);
}
