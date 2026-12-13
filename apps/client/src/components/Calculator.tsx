import { useState } from 'react';

export function Calculator() {
  const [expr, setExpr] = useState('1 + 2');
  const [result, setResult] = useState<unknown>(null);

  function compute() {
    try {
      // VULN-04
      setResult(eval(expr));
    } catch {
      setResult('error');
    }
  }

  return (
    <section>
      <h2>Calculator</h2>
      <input value={expr} onChange={(e) => setExpr(e.target.value)} />
      <button onClick={compute}>=</button>
      <pre>{String(result)}</pre>
    </section>
  );
}
