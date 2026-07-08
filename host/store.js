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
  // Migration: v0.1 databases predate the mid column (needed for history sync
  // and replay-drop). Existing rows get '' — they simply won't match any live
  // dedupe check, which is fine for old, already-delivered history.
  const hasMid = db.prepare("SELECT 1 FROM pragma_table_info('messages') WHERE name = 'mid'").get();
  if (!hasMid) db.exec("ALTER TABLE messages ADD COLUMN mid TEXT NOT NULL DEFAULT ''");

  const sessionId = randomUUID().slice(0, 8);
  db.prepare('INSERT INTO sessions (id, started_at) VALUES (?, ?)').run(sessionId, Date.now());

  const insertMsg = db.prepare(
    'INSERT INTO messages (session_id, from_id, from_name, ts, mid, iv, ciphertext) VALUES (?, ?, ?, ?, ?, ?, ?)',
  );
  const recent = db.prepare(
    'SELECT from_id, from_name, ts, mid, iv, ciphertext FROM messages WHERE session_id = ? ORDER BY ts DESC LIMIT ?',
  );

  return {
    sessionId,
    logMessage(fromId, fromName, ts, mid, iv, ciphertext) {
      insertMsg.run(sessionId, fromId, fromName, ts, mid, iv, ciphertext);
    },
    // Newest-first from SQL, reversed to chronological for replay.
    recentMessages(limit = 50) {
      return recent.all(sessionId, limit).reverse();
    },
    close() { db.close(); },
  };
}
