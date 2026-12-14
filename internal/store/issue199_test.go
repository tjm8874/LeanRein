package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
)

// Reuse the four byte-identical definitions in the v1.8 fixture to recreate
// the previous 59-trigger schema without copying another complete SQL file.
func oldReleaseDB199(t *testing.T, variant string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(leanrein.SchemaSQL)
	exec("INSERT INTO schema_migrations VALUES (95,1)")
	seedPublishedRelease(t, db)
	exec("INSERT INTO release_rechecks VALUES ('bad','rel','linux/amd64','wrong','hash_mismatch',6)")
	exec("DROP TRIGGER release_receipt_after_publish_ins_guard; DROP TRIGGER release_ledger_after_publish_del_guard")
	if variant != "missing" {
		ddl, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden_schemas", "v1.8.0.sql"))
		if err != nil {
			t.Fatal(err)
		}
		old, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer old.Close()
		if _, err := old.Exec(string(ddl)); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"release_ledger_guard_ins", "release_ledger_guard_upd", "release_receipt_after_publish_guard", "release_receipt_after_publish_del_guard"} {
			var trigger string
			if err := old.QueryRow("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?", name).Scan(&trigger); err != nil {
				t.Fatal(err)
			}
			if variant == "edited" && name == "release_receipt_after_publish_guard" {
				trigger = strings.Replace(trigger, "WHEN ", "WHEN 0 AND ", 1)
			}
			exec("DROP TRIGGER " + name)
			exec(trigger)
		}
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='trigger'").Scan(&n); err != nil || n != policy.LegacyV1190Triggers {
		t.Fatalf("%d legacy triggers: %v", n, err)
	}
	return path
}

func TestIssue199PublicationMigration(t *testing.T) {
	path := oldReleaseDB199(t, "valid")
	for i := 0; i < 2; i++ {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := st.VerifyKernelIntegrity(context.Background()); err != nil {
			t.Fatal(err)
		}
		var stage string
		var stamp, n int
		err = st.DB().QueryRow(`SELECT release_stage,published_at,
			(SELECT COUNT(*) FROM release_asset_receipts WHERE release_id='rel' AND asset_sha256='hash'
			 AND verified_at=3 AND byte_size=10 AND upload_status='smoke_verified')
			FROM release_ledgers WHERE release_id='rel'`).Scan(&stage, &stamp, &n)
		if err != nil || stage != "yanked" || stamp != 4 || n != 5 {
			t.Fatalf("open %d: %s, %d, %d: %v", i, stage, stamp, n, err)
		}
		for _, stmt := range []string{
			"DELETE FROM release_asset_receipts",
			"UPDATE release_asset_receipts SET verified_at=7",
			"UPDATE release_ledgers SET published_at=NULL",
		} {
			if _, err := st.DB().Exec(stmt); err == nil {
				t.Fatalf("open %d: accepted %s", i, stmt)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIssue199RejectDrift(t *testing.T) {
	for _, variant := range []string{"edited", "missing"} {
		t.Run(variant, func(t *testing.T) {
			path := oldReleaseDB199(t, variant)
			digest := func() string {
				db, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				got, err := computeTriggerDigestFromDB(context.Background(), db)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			before := digest()
			if st, err := Open(path); err == nil {
				st.Close()
				t.Fatal("unexpected migration of unknown definitions")
			}
			if digest() != before {
				t.Fatal("failed migration changed the schema")
			}
		})
	}
}
