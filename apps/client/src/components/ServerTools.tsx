import { useState } from 'react';
import { API_BASE } from '../lib/config';

// Calls the server-side vulnerable endpoints so each one is reachable from the UI.
export function ServerTools() {
  const [out, setOut] = useState('');
  const [q, setQ] = useState('alice');
  const [host, setHost] = useState('127.0.0.1');
  const [file, setFile] = useState('readme.txt');
  const [url, setUrl] = useState('https://example.com');

  async function call(path: string) {
    const res = await fetch(`${API_BASE}${path}`);
    setOut(await res.text());
  }

  return (
    <section>
      <h2>Server tools</h2>
      <div>
        <input value={q} onChange={(e) => setQ(e.target.value)} />
        <button onClick={() => call(`/users/search?name=${encodeURIComponent(q)}`)}>Search users</button>
      </div>
      <div>
        <input value={host} onChange={(e) => setHost(e.target.value)} />
        <button onClick={() => call(`/tools/ping?host=${encodeURIComponent(host)}`)}>Ping</button>
      </div>
      <div>
        <input value={file} onChange={(e) => setFile(e.target.value)} />
        <button onClick={() => call(`/tools/file?name=${encodeURIComponent(file)}`)}>Read file</button>
      </div>
      <div>
        <input value={url} onChange={(e) => setUrl(e.target.value)} />
        <button onClick={() => call(`/tools/fetch?url=${encodeURIComponent(url)}`)}>Fetch URL</button>
      </div>
      <pre>{out}</pre>
    </section>
  );
}
