import { useEffect, useState } from 'react';

export function MessageBridge() {
  const [last, setLast] = useState('');

  useEffect(() => {
    // VULN-09
    const handler = (event: MessageEvent) => {
      setLast(String(event.data));
    };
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
