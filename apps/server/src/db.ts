import { DatabaseSync } from 'node:sqlite';

export const db = new DatabaseSync(':memory:');

db.exec(`
  CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL
  );
  INSERT INTO users (name, password, role) VALUES
    ('alice', 'password', 'user'),
    ('bob', 'hunter2', 'user'),
    ('admin', 'admin', 'admin');
`);
