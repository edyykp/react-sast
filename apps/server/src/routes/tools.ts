import { exec, execFile } from 'node:child_process';
import path from 'node:path';
import axios from 'axios';
import { Router } from 'express';
import { ALLOWED_FETCH_HOSTS } from '../config.js';
import { isSafeHost, parseAllowedUrl, resolveInside } from '../lib/security.js';

export const toolsRouter = Router();

const FILES_DIR = path.resolve(process.cwd(), 'public-files');

toolsRouter.get('/ping', (req, res) => {
  const host = String(req.query.host ?? '127.0.0.1');
  if (!isSafeHost(host)) {
    res.status(400).type('text/plain').send('invalid host');
    return;
  }
  // FIXED VULN-12
  execFile('ping', ['-c', '1', host], { timeout: 5000 }, (err, stdout, stderr) => {
    res.type('text/plain').send(err ? stderr : stdout);
  });
});

toolsRouter.get('/uptime', (_req, res) => {
  // SAFE-05
  exec('uptime', (_err, stdout) => {
    res.type('text/plain').send(stdout);
  });
});

toolsRouter.get('/file', (req, res) => {
  const name = String(req.query.name ?? 'readme.txt');
  // FIXED VULN-13
  const file = resolveInside(FILES_DIR, name);
  if (!file) {
    res.status(400).type('text/plain').send('invalid file name');
    return;
  }
  res.sendFile(file);
});

toolsRouter.get('/fetch', async (req, res) => {
  // FIXED VULN-14
  const url = parseAllowedUrl(String(req.query.url ?? ''), ALLOWED_FETCH_HOSTS);
  if (!url) {
    res.status(400).type('text/plain').send('url not allowed');
    return;
  }
  try {
    const upstream = await axios.get(url.href, { maxRedirects: 0, timeout: 5000, maxContentLength: 1_000_000 });
    res.type('text/plain').send(String(upstream.data));
  } catch {
    res.status(502).send('upstream error');
  }
});
