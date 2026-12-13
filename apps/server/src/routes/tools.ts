import { exec } from 'node:child_process';
import path from 'node:path';
import axios from 'axios';
import { Router } from 'express';

export const toolsRouter = Router();

const FILES_DIR = path.resolve(process.cwd(), 'public-files');

toolsRouter.get('/ping', (req, res) => {
  const host = String(req.query.host ?? '127.0.0.1');
  // VULN-12
  exec('ping -c 1 ' + host, (err, stdout, stderr) => {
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
  // VULN-13
  res.sendFile(path.join(FILES_DIR, name));
});

toolsRouter.get('/fetch', async (req, res) => {
  const url = String(req.query.url ?? '');
  try {
    // VULN-14
    const upstream = await axios.get(url);
    res.type('text/plain').send(String(upstream.data));
  } catch {
    res.status(502).send('upstream error');
  }
});
