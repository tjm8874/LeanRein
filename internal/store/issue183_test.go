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

func TestIssue183RoundGuardsGenerated(t *testing.T) {
	before, block, ok := strings.Cut(leanrein.SchemaSQL, "\n-- BEGIN LEAN-GENERATED SSOT TRIGGERS")
	for _, name := range []string{"collab_round_guard_ins", "collab_round_immutable"} {
		ddl := "CREATE TRIGGER " + name + "\n"
		if !ok || strings.Contains(before, ddl) || strings.Count(block, ddl) != 1 {
			t.Fatalf("ISSUE_183_HANDWRITTEN_ROUND_GUARD: %s", name)
		}
	}
}

func TestIssue183StoredRoundAfterUpgrade(t *testing.T) {
	ddl, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden_schemas", "v1.8.0.sql"))
	if err != nil {
		t.Fatal(err)
	}
	verifyStoredRound(t, string(ddl), 180)
}

func verifyStoredRound(t *testing.T, ddl string, version int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "previous.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO schema_migrations(version,applied_at) VALUES (?,1)", version); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO principals VALUES ('owner','human','Owner',NULL,'loopback',1);
		INSERT INTO projects VALUES ('p','P','/test','loopback_only','none',0,3,5,'cfg',1);
		INSERT INTO project_members VALUES ('p','owner','owner',1,NULL);
		INSERT INTO agent_profiles VALUES ('default',1,'test','sys','profile_project','{}','[]',1);
		INSERT INTO sessions VALUES ('s','p','shared_channel','owner','default',1,NULL,NULL,'test',1,1);
		INSERT INTO space_members VALUES ('s','p','owner','lead_editor','artifact_only',1,1);
		INSERT INTO collab_chains(chain_id,session_id,project_id,stage,lead_editor_principal_id,
			lead_model_family,created_at,updated_at) VALUES ('c','s','p','parallel_review','owner','local',1,1);
		INSERT INTO run_model_families VALUES ('c','owner','local','ep');
		INSERT INTO collab_rounds VALUES ('c',1,'original','owner','local','["reviewer"]',2,1);`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := st.VerifyKernelIntegrity(context.Background()); err != nil {
			t.Fatal(err)
		}
		var target string
		if err := st.DB().QueryRow("SELECT target_sha256 FROM collab_rounds WHERE chain_id='c' AND round_no=1").Scan(&target); err != nil || target != "original" {
			t.Fatalf("reopened round: %q %v", target, err)
		}
		if _, err := st.DB().Exec("UPDATE collab_rounds SET target_sha256='replacement' WHERE chain_id='c'"); err == nil || !strings.Contains(err.Error(), "rows are immutable") {
			t.Fatalf("expected an immutable round: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
