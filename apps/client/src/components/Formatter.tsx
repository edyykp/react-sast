import { useState } from 'react';

const TRANSFORMS = {
  upper: (value: string) => value.toUpperCase(),
  lower: (value: string) => value.toLowerCase(),
  reverse: (value: string) => [...value].reverse().join(''),
  trim: (value: string) => value.trim(),
};

type TransformName = keyof typeof TRANSFORMS;

export function Formatter() {
  const [name, setName] = useState<TransformName>('upper');
  const [out, setOut] = useState('');

  function run() {
    // FIXED VULN-05
    setOut(TRANSFORMS[name]('  hello  '));
  }

  return (
    <section>
      <h2>Custom formatter</h2>
      <select value={name} onChange={(e) => setName(e.target.value as TransformName)}>
        {(Object.keys(TRANSFORMS) as TransformName[]).map((key) => (
          <option key={key} value={key}>
            {key}
          </option>
        ))}
      </select>
      <button onClick={run}>Run</button>
      <pre>{out}</pre>
    </section>
  );
}
