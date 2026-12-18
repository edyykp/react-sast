import { useState } from 'react';
import { evaluate } from '../lib/calc';

export function Calculator() {
  const [expr, setExpr] = useState('1 + 2');
  const [result, setResult] = useState<unknown>(null);

  function compute() {
    try {
      // FIXED VULN-04
      setResult(evaluate(expr));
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
