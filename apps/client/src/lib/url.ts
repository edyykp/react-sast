const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

// Returns the normalized URL only when it uses an allowed scheme (blocks javascript:, data:, ...).
export function safeHref(input: string, origin: string = window.location.origin): string | undefined {
  try {
    const url = new URL(input, origin);
    return ALLOWED_PROTOCOLS.has(url.protocol) ? url.href : undefined;
  } catch {
    return undefined;
  }
}

// Returns a path on the same origin, or undefined for absolute/protocol-relative URLs to other sites.
export function sameOriginTarget(input: string, origin: string = window.location.origin): string | undefined {
  try {
    const url = new URL(input, origin);
    return url.origin === origin ? `${url.pathname}${url.search}${url.hash}` : undefined;
  } catch {
    return undefined;
  }
}
