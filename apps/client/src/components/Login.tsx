import { useEffect, useState } from 'react';
import { API_BASE } from '../lib/config';
import { fetchSession, newCsrfToken } from '../lib/auth';

export function Login() {
  const [username, setUsername] = useState('alice');
  const [password, setPassword] = useState('password');
  const [status, setStatus] = useState('checking session');

  useEffect(() => {
    fetchSession()
      .then((ok) => setStatus(ok ? 'logged in' : 'logged out'))
      .catch(() => setStatus('logged out'));
  }, []);

  async function login() {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Csrf-Token': newCsrfToken(),
      },
      body: JSON.stringify({ username, password }),
    });
    setStatus(res.ok ? 'logged in' : 'login failed');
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
