// Session history — node:sqlite, host side.
//
// Only ciphertext is stored. Open nearline.db after a chat and you'll see
// base64 gibberish in the body column: that's the E2E proof.

import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dbPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'nearline.db');

export function openStore() {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      started_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      session_id TEXT NOT NULL,
      from_id TEXT NOT NULL,
      from_name TEXT NOT NULL,
      ts INTEGER NOT NULL,
      iv TEXT NOT NULL,
      ciphertext TEXT NOT NULL
    );
  `);

  const sessionId = randomUUID().slice(0, 8);
  db.prepare('INSERT INTO sessions (id, started_at) VALUES (?, ?)').run(sessionId, Date.now());

  const insertMsg = db.prepare(
    'INSERT INTO messages (session_id, from_id, from_name, ts, iv, ciphertext) VALUES (?, ?, ?, ?, ?, ?)',
  );

  return {
    sessionId,
    logMessage(fromId, fromName, ts, iv, ciphertext) {
      insertMsg.run(sessionId, fromId, fromName, ts, iv, ciphertext);
    },
    close() { db.close(); },
  };
}
