import { useRef, useState } from 'react';

export function Preview() {
  const ref = useRef<HTMLDivElement>(null);
  const [html, setHtml] = useState('<b>preview</b>');

  function render() {
    if (ref.current) {
      // VULN-06
      ref.current.innerHTML = html;
    }
  }

  return (
    <section>
      <h2>Bio preview</h2>
      <textarea value={html} onChange={(e) => setHtml(e.target.value)} />
      <button onClick={render}>Preview</button>
      <div ref={ref} />
    </section>
  );
}
