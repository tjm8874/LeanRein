package store

import (
	"bytes"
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

func TestSnapshotMigration230(t *testing.T) {
	checkGuardMigration(t, "snapshot_before_230.sql", "topic_share_item_bounds_upd", "topic_share_items")
}

func TestSnapshotMigration225(t *testing.T) {
	old, err := os.ReadFile("../../tests/snapshot_before_225.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"old", "initial", "mixed", "tampered"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "before225.db")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err = s.BootstrapProject(context.Background(), BootstrapParams{ProjectID: "p"}); err != nil {
				t.Fatal(err)
			}
			exec := func(sql string) {
				t.Helper()
				if _, err := s.DB().Exec(sql); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "mixed" {
				older, err := os.ReadFile("../../tests/snapshot_before_220.sql")
				if err != nil {
					t.Fatal(err)
				}
				exec(string(older))
				_, update, found := bytes.Cut(old, []byte("DROP TRIGGER topic_share_item_bounds_upd;"))
				if !found {
					t.Fatal("missing previous UPDATE")
				}
				exec("DROP TRIGGER topic_share_item_bounds_upd;" + string(update))
			} else if mode == "initial" {
				before230, err := os.ReadFile("../../tests/snapshot_before_230.sql")
				if err != nil {
					t.Fatal(err)
				}
				exec(string(before230))
			} else {
				exec(string(old))
			}
			if mode == "tampered" {
				exec("DROP TRIGGER topic_share_item_bounds_upd; CREATE TRIGGER topic_share_item_bounds_upd BEFORE UPDATE ON topic_share_items BEGIN SELECT 1; END")
			}
			exec(`INSERT INTO events(event_id,session_id,turn_seq,kind,taint_class,parts_json,text_content,created_at) VALUES(1,'sess-p',1,'user_msg','none','[]','ev',1);
			INSERT INTO topic_shares VALUES('share','p','sess-p',NULL,'sess-p','human:owner','snapshot_frozen',1,1);
			INSERT INTO topic_share_items VALUES(1,'share','p',1,'original',NULL,0);`)
			if mode == "initial" {
				exec("UPDATE topic_share_items SET excerpt_text='reintroduced',scrubbed_tombstone=1 WHERE item_id=1")
			} else {
				exec(`DELETE FROM events WHERE event_id=1;
			UPDATE topic_share_items SET excerpt_text='reintroduced' WHERE item_id=1;`)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(path)
			if mode != "old" && mode != "initial" {
				if err == nil {
					s.Close()
					t.Fatal("accepted invalid previous guards")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var excerpt string
			var count int
			if err = s.DB().QueryRow("SELECT excerpt_text,(SELECT count(*) FROM topic_share_items_fts WHERE topic_share_items_fts MATCH 'reintroduced') FROM topic_share_items WHERE item_id=1 AND scrubbed_tombstone=1").Scan(&excerpt, &count); err != nil || excerpt != "[deleted_by_author]" || count != 0 {
				t.Fatalf("migration: %q count=%d err=%v", excerpt, count, err)
			}
			if _, err = s.DB().Exec("UPDATE topic_share_items SET excerpt_text='again' WHERE item_id=1"); err == nil {
				t.Fatal("allowed excerpt-only rewrite after migration")
			}
		})
	}
}
