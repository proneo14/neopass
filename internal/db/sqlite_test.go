package db

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

const noSuchDir = "no-such-dir" // makes RunMigrations use the embedded files

func openTestDB(t *testing.T) *SQLiteDB {
	t.Helper()
	d, err := NewSQLiteDB(filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func migrate(t *testing.T, d *SQLiteDB, dir string) {
	t.Helper()
	if err := d.RunMigrations(context.Background(), dir); err != nil {
		t.Fatalf("migrate from %s: %v", dir, err)
	}
}

func exec(t *testing.T, d *SQLiteDB, query string) {
	t.Helper()
	if _, err := d.DB.Exec(query); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// columns maps "table.column" to its type for the whole schema.
func columns(t *testing.T, d *SQLiteDB) map[string]string {
	t.Helper()
	rows, err := d.DB.Query(`SELECT m.name || '.' || c.name, c.type FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			t.Fatal(err)
		}
		out[name] = typ
	}
	return out
}

func TestEmbeddedMigrations_FreshDatabase(t *testing.T) {
	embedded, folder := openTestDB(t), openTestDB(t)
	migrate(t, embedded, noSuchDir)
	migrate(t, folder, "../../migrations/sqlite")
	got := columns(t, embedded)
	if !reflect.DeepEqual(got, columns(t, folder)) {
		t.Error("embedded and folder migrations give different schemas")
	}
	for _, c := range []string{"sends.slug", "collections.id", "collection_entries.encrypted_data", "passkey_credentials.rp_id"} {
		if _, ok := got[c]; !ok {
			t.Errorf("missing %s", c)
		}
	}
}

func TestEmbeddedMigrations_UpgradeOldDesktopDatabase(t *testing.T) {
	d, fresh := openTestDB(t), openTestDB(t)
	migrate(t, d, "testdata/old_embedded_migrations")
	exec(t, d, `INSERT INTO users (id, email, auth_hash, salt) VALUES ('u1', 'a@example.com', x'01', x'02')`)
	exec(t, d, `INSERT INTO vault_entries (id, user_id, entry_type, encrypted_data, nonce) VALUES ('e1', 'u1', 'login', x'c0ffee', x'03')`)
	exec(t, d, `INSERT INTO shared_2fa (id, from_user_id, to_user_id, encrypted_totp_secret, expires_at) VALUES ('s1', 'u1', 'u1', x'04', '2030')`)
	exec(t, d, `INSERT INTO emergency_access (id, grantor_id, grantee_email, status, access_type) VALUES ('11111111-1111-1111-1111-111111111111', 'u1', 'b@example.com', 'invited', 'view')`)

	migrate(t, d, noSuchDir)
	migrate(t, d, noSuchDir) // every later start runs this again
	migrate(t, fresh, noSuchDir)

	if !reflect.DeepEqual(columns(t, d), columns(t, fresh)) {
		t.Error("upgraded schema differs from a fresh one")
	}
	var data []byte
	if err := d.DB.QueryRow(`SELECT encrypted_data FROM vault_entries WHERE id = 'e1'`).Scan(&data); err != nil || string(data) != "\xc0\xff\xee" {
		t.Errorf("vault entry not preserved: %x, %v", data, err)
	}
	for _, table := range []string{"users", "shared_2fa", "emergency_access"} {
		var n int
		if err := d.DB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s: %d rows, %v", table, n, err)
		}
	}

	for _, x := range []*SQLiteDB{d, fresh} {
		exec(t, x, `INSERT INTO users (id, email, auth_hash, salt) VALUES ('u2', 'c@example.com', x'01', x'02')`)
		exec(t, x, `INSERT INTO vault_entries (id, user_id, entry_type, encrypted_data, nonce) VALUES ('k1', 'u2', 'ssh_key', x'05', x'06')`)
		if _, err := x.DB.Exec(`INSERT INTO vault_entries (id, user_id, entry_type, encrypted_data, nonce) VALUES ('k2', 'u2', 'bogus', x'05', x'06')`); err == nil {
			t.Error("unknown entry types should still be rejected")
		}
		// The edited schema must also load on a new connection with writable_schema off.
		if _, err := x.DB.Exec(`PRAGMA writable_schema=OFF; UPDATE sqlite_master SET sql = sql`); err == nil {
			t.Error("schema left writable")
		}
	}
}
