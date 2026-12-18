import { useState } from 'react';
import { safeHref } from '../lib/url';

export function LinkCard() {
  const [url, setUrl] = useState('https://example.com');
  const href = safeHref(url);

  return (
    <section>
      <h2>Profile website</h2>
      <input value={url} onChange={(e) => setUrl(e.target.value)} />
      {/* FIXED VULN-02 */}
      {href ? (
        <a href={href} rel="noopener noreferrer">
          Visit website
        </a>
      ) : (
        <span>Only http(s) links are allowed</span>
      )}
    </section>
  );
}
