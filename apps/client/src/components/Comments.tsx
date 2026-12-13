import { useEffect, useState } from 'react';
import DOMPurify from 'dompurify';
import { API_BASE } from '../lib/config';

interface Comment {
  id: number;
  author: string;
  body: string;
}

export function Comments() {
  const [comments, setComments] = useState<Comment[]>([]);
  const [body, setBody] = useState('');

  useEffect(() => {
    fetch(`${API_BASE}/comments`)
      .then((r) => r.json())
      .then(setComments)
      .catch(() => setComments([]));
  }, []);

  async function submit() {
    const res = await fetch(`${API_BASE}/comments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ author: 'guest', body }),
    });
    setComments(await res.json());
    setBody('');
  }

  return (
    <section>
      <h2>Comments</h2>
      <textarea value={body} onChange={(e) => setBody(e.target.value)} />
      <button onClick={submit}>Post</button>
      <h3>Raw rendering</h3>
      {comments.map((c) => (
        // VULN-01
        <div key={c.id} dangerouslySetInnerHTML={{ __html: c.body }} />
      ))}
      <h3>Sanitized rendering</h3>
      {comments.map((c) => (
        // SAFE-01
        <div key={c.id} dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(c.body) }} />
      ))}
    </section>
  );
}
