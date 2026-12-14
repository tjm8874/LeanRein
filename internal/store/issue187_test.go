package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
)

func TestIssue187GeneratedRecheck(t *testing.T) {
	const name = "CREATE TRIGGER release_recheck_auto_yank\n"
	before, tail, found := strings.Cut(leanrein.SchemaSQL, "\n-- BEGIN LEAN-GENERATED SSOT TRIGGERS")
	block, _, closed := strings.Cut(tail, "\n-- END LEAN-GENERATED SSOT TRIGGERS")
	if !found || !closed || strings.Contains(before, name) || strings.Count(block, name) != 1 {
		t.Fatal("ISSUE_187_HANDWRITTEN_RECHECK")
	}
}

func TestIssue187RecheckAfterUpgrade(t *testing.T) {
	ddl, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden_schemas", "v1.8.0.sql"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(string(ddl)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO schema_migrations(version,applied_at) VALUES (180,1)"); err != nil {
		t.Fatal(err)
	}
	seedPublishedRelease(t, db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"published/passed", "yanked/yanked"} {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := st.VerifyKernelIntegrity(context.Background()); err != nil {
			t.Fatal(err)
		}
		var state string
		var checks int
		err = st.DB().QueryRow(`SELECT release_stage||'/'||post_release_smoke_status,
			(SELECT count(*) FROM release_rechecks WHERE release_id='rel') FROM release_ledgers WHERE release_id='rel'`).Scan(&state, &checks)
		if err != nil || state != want || checks != i+1 {
			t.Fatalf("open %d: %s, %d checks, %v", i, state, checks, err)
		}
		if i == 0 {
			if _, err := st.DB().Exec("INSERT INTO release_rechecks VALUES ('new','rel','linux/amd64','missing','download_failed',6)"); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func seedPublishedRelease(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`
		INSERT INTO principals VALUES ('owner','human','Owner',NULL,'loopback',1);
		INSERT INTO projects VALUES ('p','P','/test','loopback_only','none',0,3,5,'cfg',1);
		INSERT INTO project_members VALUES ('p','owner','owner',1,NULL);
		INSERT INTO paired_devices VALUES ('dev','owner','biometric_wearable','Device','pem',1,0,0,'active',1,NULL);
		INSERT INTO approval_challenges VALUES ('ch','ap','p','dev','scm_release','tag:v1.8.0','hash','sum',1,9999999999,NULL);
		INSERT INTO approvals VALUES ('ap','p',NULL,'run',NULL,'owner','owner','scm_release','interactive',
			NULL,NULL,'release','write_external','ext','tag:v1.8.0','hash','release','sum',8000,9999999998,9999999999,
			'approved','dev','ch','biometric_sig_release_sha256','hardware_biometric','owner',2,NULL);
		INSERT INTO release_ledgers VALUES ('rel','p','v1.8.0','#187','task',NULL,'1.8.0','{"g0":"passed"}',
			'sha','sha','sha','tree','{"go":"1.27"}','{}','ap','merged','pending',NULL,NULL,NULL);`); err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{"darwin/arm64", "windows/arm64", "windows/amd64", "linux/arm64", "linux/amd64"} {
		if _, err := db.Exec("INSERT INTO release_asset_receipts VALUES ('rel',?,'hash',10,'smoke_verified',3)", platform); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE release_ledgers SET release_stage='published',post_release_smoke_status='passed',published_at=4;
		INSERT INTO release_rechecks VALUES ('old','rel','linux/amd64','hash','passed',5);`); err != nil {
		t.Fatal(err)
	}
}
