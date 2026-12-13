import cors from 'cors';
import express from 'express';
import { authRouter } from './routes/auth.js';
import { commentsRouter } from './routes/comments.js';
import { settingsRouter } from './routes/settings.js';
import { toolsRouter } from './routes/tools.js';
import { usersRouter } from './routes/users.js';

export function createApp() {
  const app = express();

  // VULN-17
  app.use(cors({ origin: true, credentials: true }));
  app.use(express.json());

  app.use('/api/auth', authRouter);
  app.use('/api/comments', commentsRouter);
  app.use('/api/settings', settingsRouter);
  app.use('/api/tools', toolsRouter);
  app.use('/api/users', usersRouter);

  return app;
}
