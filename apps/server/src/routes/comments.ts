import { Router } from 'express';
import _ from 'lodash';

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
  const { author, body } = _.pick(req.body as Record<string, unknown>, ['author', 'body']);
  comments.push({ id: comments.length + 1, author: String(author ?? 'guest'), body: String(body ?? '') });
  res.json(comments);
});
