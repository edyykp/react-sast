import { useRef, useState } from 'react';
import DOMPurify from 'dompurify';

export function Preview() {
  const ref = useRef<HTMLDivElement>(null);
  const [html, setHtml] = useState('<b>preview</b>');

  function render() {
    if (ref.current) {
      // FIXED VULN-06
      const clean = new DOMParser().parseFromString(DOMPurify.sanitize(html), 'text/html');
      ref.current.replaceChildren(...clean.body.childNodes);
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
