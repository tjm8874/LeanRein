package api

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

// LeanRein.Bridge.verdict_guard, LeanRein.Bridge.verdict_refines and
// LeanRein.SSOTIr.verdict_requires_independent_reviewer.
func TestIssue212VerdictMatrix(t *testing.T) {
	if _, e := os.Stat("../../spec/.lake/build/bin/leanrein-oracle"); os.IsNotExist(e) {
		t.Skip("build spec with lake build for oracle parity")
	}
	raw, err := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "verdict-table").Output()
	if err != nil || len(strings.Fields(string(raw))) != 64 {
		t.Fatal("verdict oracle", err)
	}
	d := cases204(t)
	if mutant := os.Getenv("VERDICT_MUTANT"); mutant != "" {
		action, guard, _ := strings.Cut(mutant, "-")
		if action != "ins" && action != "upd" {
			t.Fatal(action)
		}
		name := "verdict_guard_" + action
		var sqlText string
		if e := d.r.st.DB().QueryRow("SELECT sql FROM sqlite_master WHERE name=?", name).Scan(&sqlText); e != nil {
			t.Fatal(e)
		}
		switch guard {
		case "role":
			sqlText = strings.Replace(sqlText, "WHEN (", "WHEN 0 AND (", 1)
		case "self":
			sqlText = strings.Replace(sqlText, "OR NEW.reviewer", "OR 0 AND NEW.reviewer", 1)
		case "family":
			sqlText = strings.Replace(sqlText, "WHEN NEW.model", "WHEN 0 AND NEW.model", 1)
		}
		d.must("DROP TRIGGER " + name)
		d.must(sqlText)
	}
	d.must("INSERT INTO collab_chains VALUES ('v','sess-default','default','parallel_review','agent:local-qwen4','qwen',1,1,'HEAD',1,3,1000000,0,0,NULL,1,1)")
	d.must(`INSERT INTO collab_rounds VALUES ('v',1,'sha','agent:local-qwen4','qwen','["agent:or-grok"]',2,1)`)
	const insert = "INSERT INTO review_verdicts VALUES ('id','v',1,'sha',?,?,0,?,?,?,NULL,1)"
	for i, expected := range strings.Fields(string(raw)) {
		flag := func(n uint) bool { return (i>>n)&1 == 1 }
		want, parseErr := strconv.ParseBool(expected)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if policy.CanSubmitReviewVerdict(flag(0), flag(1), flag(2), flag(3), flag(4), flag(5)) != want {
			t.Fatal("Go predicate", i)
		}
		for _, other := range []string{"abstain", "request_changes"} {
			for _, update := range []bool{false, true} {
				ctx := context.Background()
				err := d.r.st.WithWriteTx(ctx, func(tx *sql.Tx) error {
					must := func(q string, a ...any) {
						if _, e := tx.Exec(q, a...); e != nil {
							t.Fatal(q, e)
						}
					}
					must("SAVEPOINT sample")
					defer must("ROLLBACK TO sample")
					if update {
						must(insert, "agent:or-grok", "grok", "approve", 0, 0)
					}
					reviewer, family, role, v := "agent:or-grok", "grok", "observer", other
					if flag(1) {
						reviewer, family = "agent:local-qwen4", "qwen"
					}
					if flag(0) {
						role = "reviewer"
					}
					if !flag(2) {
						family = "spoof"
					}
					if flag(3) {
						v = "approve"
					}
					must("UPDATE space_members SET collab_role=?,editor_mode='none' WHERE session_id='sess-default' AND principal_id=?", role, reviewer)
					p0, p1 := (i>>4)&1, (i>>5)&1
					e := store.CheckReviewVerdict(ctx, tx, "v", 1, "sha", reviewer, family, v, p0, p1)
					if (e == nil) != want {
						t.Fatalf("preflight %d: %v", i, e)
					}
					q := insert
					if update {
						q = "UPDATE review_verdicts SET reviewer_principal_id=?,model_family=?,verdict=?,p0_finding_count=?,p1_finding_count=?"
					}
					_, e = tx.Exec(q, reviewer, family, v, p0, p1)
					if (e == nil) != want {
						t.Fatalf("ISSUE212_SQL %d update=%v: %v", i, update, e)
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
