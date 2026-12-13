import { useEffect } from 'react';

export function Redirect() {
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const next = params.get('next');
    if (next) {
      // VULN-03
      window.location.href = next;
    }
  }, []);

  return (
    <section>
      <h2>Post-login redirect</h2>
      <p>Open the app with ?next=URL to be redirected.</p>
    </section>
  );
}
