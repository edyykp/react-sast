import { useState } from 'react';
import { API_BASE, API_KEY } from '../lib/config';
import { loadSession, newCsrfToken, saveSession } from '../lib/auth';

export function Login() {
  const [username, setUsername] = useState('alice');
  const [password, setPassword] = useState('password');
  const [status, setStatus] = useState(loadSession() ? 'logged in' : 'logged out');

  async function login() {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Api-Key': API_KEY,
        'X-Csrf-Token': newCsrfToken(),
      },
      body: JSON.stringify({ username, password }),
    });
    if (res.ok) {
      const data = (await res.json()) as { token: string };
      saveSession(data.token);
      setStatus('logged in');
    } else {
      setStatus('login failed');
    }
  }

  return (
    <section>
      <h2>Login</h2>
      <input value={username} onChange={(e) => setUsername(e.target.value)} />
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      <button onClick={login}>Login</button>
      <p>Status: {status}</p>
    </section>
  );
}
