import { Router } from 'express';

export const commentsRouter = Router();

interface Comment {
  id: number;
  author: string;
  body: string;
}

const comments: Comment[] = [{ id: 1, author: 'alice', body: '<i>Welcome!</i>' }];

commentsRouter.get('/', (_req, res) => {
  res.json(comments);
});

commentsRouter.post('/', (req, res) => {
  const { author, body } = (req.body ?? {}) as { author?: unknown; body?: unknown };
  comments.push({
    id: comments.length + 1,
    author: String(author ?? 'guest').slice(0, 64),
    body: String(body ?? '').slice(0, 2000),
  });
  res.json(comments);
});
