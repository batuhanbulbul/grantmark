import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import { MIGRATIONS, migrate, openDatabase } from '../src/db';
import { LicenseStore } from '../src/olp/licenses';

const tables = (db: ReturnType<typeof openDatabase>) =>
  (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as { name: string }[]).map(
    (row) => row.name,
  );

describe('database', () => {
  it('applies every migration when opened', () => {
    const db = openDatabase(':memory:');
    expect(tables(db)).toEqual(
      expect.arrayContaining(['declarations', 'events', 'registries', 'rights_subjects', 'schema_migrations', 'subject_class_members']),
    );
    const applied = db.prepare('SELECT id FROM schema_migrations ORDER BY id').all() as { id: number }[];
    expect(applied.map((row) => row.id)).toEqual(MIGRATIONS.map((m) => m.id));
  });

  it('does nothing when migrated again', () => {
    const db = openDatabase(':memory:');
    expect(migrate(db)).toBe(0);
  });

  it('numbers migrations in order without gaps', () => {
    expect(MIGRATIONS.map((m) => m.id)).toEqual(MIGRATIONS.map((_, i) => i + 1));
  });

  it('keeps the assets of a database from before migration 7, whose sidecar manifests it does not know', () => {
    const db = new DatabaseSync(':memory:');
    db.exec('CREATE TABLE schema_migrations (id INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)');
    for (const migration of MIGRATIONS.filter((m) => m.id < 7)) {
      db.exec(migration.sql);
      db.prepare("INSERT INTO schema_migrations (id, name, applied_at) VALUES (?, ?, '2026-12-01T00:00:00.000Z')").run(migration.id, migration.name);
    }
    db.exec('PRAGMA foreign_keys = OFF');
    db.exec("INSERT INTO assets (license_id, sha256, mime, mode, created_at) VALUES ('lic_1', 'ab', 'image/png', 'sidecar', '2026-12-01T00:00:00.000Z')");
    expect(migrate(db)).toBe(MIGRATIONS.length - 6);
    expect(db.prepare('SELECT license_id, sha256, mode, manifest_sha256 FROM assets').all()).toEqual([
      expect.objectContaining({ license_id: 'lic_1', sha256: 'ab', mode: 'sidecar', manifest_sha256: null }),
    ]);
    const store = new LicenseStore(db, () => new Date());
    expect(store.hasManifest('lic_1', 'ab', 'cd')).toBe(false);
    expect(migrate(db)).toBe(0);
  });

  it('enforces foreign keys', () => {
    const db = openDatabase(':memory:');
    expect(() =>
      db
        .prepare(
          `INSERT INTO declarations (hcrn, version, content, sha256, registry_url, subject_hcsi, first_published_at)
           VALUES ('HCRN-0000-0068-F', 1, x'00', 'x', 'https://unknown.example', 'HCSI-0000-0034-T', '2026-01-01T00:00:00.000Z')`,
        )
        .run(),
    ).toThrow(/FOREIGN KEY/);
  });

  it('keeps the event log append-only', () => {
    const db = openDatabase(':memory:');
    db.prepare("INSERT INTO events (at, type, subject, data) VALUES ('2026-01-01T00:00:00.000Z', 'test', 'x', '{}')").run();
    expect(() => db.prepare("UPDATE events SET type = 'changed'").run()).toThrow(/append-only/);
    expect(() => db.prepare('DELETE FROM events').run()).toThrow(/append-only/);
  });
});
