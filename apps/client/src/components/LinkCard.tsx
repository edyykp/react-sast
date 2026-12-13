import { useState } from 'react';

export function LinkCard() {
  const [url, setUrl] = useState('https://example.com');

  return (
    <section>
      <h2>Profile website</h2>
      <input value={url} onChange={(e) => setUrl(e.target.value)} />
      {/* VULN-02 */}
      <a href={url}>Visit website</a>
    </section>
  );
}
