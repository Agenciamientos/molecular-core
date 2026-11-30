import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/**
 * Opens a Node 22 built-in node:sqlite database with WAL mode, foreign keys,
 * busy timeout, and incremental auto-vacuum for reliable disk reclamation.
 */
export function openSqliteDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA auto_vacuum = INCREMENTAL;');
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = NORMAL;');
  }
  return db;
}

/**
 * Executes a synchronous callback inside an atomic SQLite IMMEDIATE transaction.
 */
export function withTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE;');
  try {
    const result = fn();
    db.exec('COMMIT;');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // Ignore rollback failure if connection already aborted
    }
    throw err;
  }
}

/**
 * Produces a standalone, WAL-consistent, compacted SQLite snapshot file at `destPath`
 * using SQLite's built-in `VACUUM INTO` statement without blocking concurrent readers.
 */
export function vacuumSqliteInto(db: DatabaseSync, destPath: string): void {
  const resolved = path.resolve(destPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  try {
    fs.unlinkSync(resolved);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }
  db.prepare('VACUUM INTO ?').run(resolved);
}
