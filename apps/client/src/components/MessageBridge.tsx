import { useEffect, useState } from 'react';

export function MessageBridge() {
  const [last, setLast] = useState('');

  useEffect(() => {
    const handler = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      setLast(String(event.data));
    };
    // FIXED VULN-09
    window.addEventListener('message', handler);
    return () => window.removeEventListener('message', handler);
  }, []);

  return (
    <section>
      <h2>Embedded widget bridge</h2>
      <p>Last message: {last}</p>
    </section>
  );
}
