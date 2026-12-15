package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIssue216GovernanceMigration(t *testing.T) {
	old, err := os.ReadFile("../../tests/governance_before_216.sql")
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
			if err := s.DB().QueryRow("SELECT sql FROM sqlite_master WHERE name='project_last_owner_guard_upd'").Scan(&original); err != nil {
				t.Fatal(err)
			}
			if _, err = s.DB().Exec(string(old)); err != nil {
				t.Fatal(err)
			}
			if mode != "old" {
				if mode == "tampered" {
					original = "CREATE TRIGGER project_last_owner_guard_upd BEFORE UPDATE ON project_members BEGIN SELECT 1; END"
				}
				if _, err = s.DB().Exec("DROP TRIGGER project_last_owner_guard_upd;" + original); err != nil {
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
					t.Fatal("accepted modified or partial governance history")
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
