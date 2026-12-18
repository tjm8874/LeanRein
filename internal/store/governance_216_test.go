package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIssue216GovernanceMigration(t *testing.T) {
	checkGuardMigration(t, "governance_before_216.sql", "project_last_owner_guard_upd", "project_members")
}

func TestSnapshotMigration220(t *testing.T) {
	checkGuardMigration(t, "snapshot_before_220.sql", "topic_share_item_bounds_upd", "topic_share_items")
}

func checkGuardMigration(t *testing.T, fixture, trigger, table string) {
	old, err := os.ReadFile("../../tests/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"old", "tampered", "partial"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "prev.db")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			var original string
			if err := s.DB().QueryRow("SELECT sql FROM sqlite_master WHERE name=?", trigger).Scan(&original); err != nil {
				t.Fatal(err)
			}
			if _, err = s.DB().Exec(string(old)); err != nil {
				t.Fatal(err)
			}
			if mode != "old" {
				if mode == "tampered" {
					original = "CREATE TRIGGER " + trigger + " BEFORE UPDATE ON " + table + " BEGIN SELECT 1; END"
				}
				if _, err = s.DB().Exec("DROP TRIGGER " + trigger + ";" + original); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = s.DB().Exec("INSERT INTO principals VALUES ('original','human','original',NULL,'loopback',1)"); err != nil {
				t.Fatal(err)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(path)
			if mode != "old" {
				if err == nil {
					s.Close()
					t.Fatal("accepted modified or partial trigger history")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if _, _, _, _, err = s.VerifyKernelIntegrity(context.Background()); err != nil {
				t.Fatal(err)
			}
			var name string
			if err = s.DB().QueryRow("SELECT display_name FROM principals WHERE principal_id='original'").Scan(&name); err != nil || name != "original" {
				t.Fatalf("legacy row lost: %v", err)
			}
		})
	}
}
