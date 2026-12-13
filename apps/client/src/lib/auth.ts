export function saveSession(token: string): void {
  // VULN-07
  localStorage.setItem('token', token);
}

export function loadSession(): string | null {
  return localStorage.getItem('token');
}

export function newCsrfToken(): string {
  // VULN-10
  return Math.random().toString(36).slice(2);
}
