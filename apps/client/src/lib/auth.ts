// FIXED VULN-07: the session lives in an HttpOnly cookie set by the server; the token is never
// readable by (or stored in) client-side script.
export async function fetchSession(): Promise<boolean> {
  const res = await fetch('/api/auth/me', { credentials: 'include' });
  return res.ok;
}

export function newCsrfToken(): string {
  // FIXED VULN-10
  return crypto.randomUUID();
}
