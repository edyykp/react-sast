import { useState } from 'react';

export function Formatter() {
  const [template, setTemplate] = useState('return value.toUpperCase();');
  const [out, setOut] = useState('');

  function run() {
    // VULN-05
    const fn = new Function('value', template);
    setOut(String(fn('hello')));
  }

  return (
    <section>
      <h2>Custom formatter</h2>
      <input value={template} onChange={(e) => setTemplate(e.target.value)} />
      <button onClick={run}>Run</button>
      <pre>{out}</pre>
    </section>
  );
}
