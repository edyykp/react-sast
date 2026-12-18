import { useEffect } from 'react';
import { sameOriginTarget } from '../lib/url';

export function Redirect() {
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const next = params.get('next');
    const target = next ? sameOriginTarget(next) : undefined;
    if (target) {
      // FIXED VULN-03
      window.location.assign(target);
    }
  }, []);

  return (
    <section>
      <h2>Post-login redirect</h2>
      <p>Open the app with ?next=URL to be redirected.</p>
    </section>
  );
}
