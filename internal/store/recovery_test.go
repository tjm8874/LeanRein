package store

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"
)

const recoveryEpoch = 1700000000

func recoveryAttempt(t *testing.T, s *Store, path, cut string, amount int64) error {
	t.Helper()
	ctx := context.Background()
	record := func(suffix string) {
		f, err := os.OpenFile(path+suffix, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteString("x"); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	record(".calls")
	_, err := s.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
		EffectID: "e", ProjectID: "default", SessionID: "sess-default", ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", IdempotencyKey: "e", PayloadJSON: "{}", ApprovalID: "a",
	}, ReserveRequest{ReservationID: "r", ProjectID: "default", PrincipalID: "human:owner", EndpointID: "local-qwen4", Model: "qwen", ReserveMicroUSD: amount, ServerOwnerCap: 10000})
	if err != nil {
		return err
	}
	if cut == "preSend" {
		os.Exit(86)
	}
	// The append-only sink stands in for the peer. No external service is contacted.
	record(".sends")
	if cut == "sent" {
		os.Exit(86)
	}
	if err = s.FinalizePeerDispatchAtomic(ctx, "e", "r", "confirmed", "receipt", amount, 1, 1); err != nil {
		t.Fatal(err)
	}
	if cut == "final" {
		os.Exit(86)
	}
	return nil
}

func TestRecoveryChild240(t *testing.T) {
	path := os.Getenv("LEANREIN_CRASH_DB")
	if path == "" {
		t.Skip("subprocess only")
	}
	cut := os.Getenv("LEANREIN_CRASH_CUT")
	amount, err := strconv.ParseInt(os.Getenv("LEANREIN_CRASH_AMOUNT"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	sqlite.MustRegisterScalarFunction("stop_at_cut", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) { os.Exit(86); return nil, nil })
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.NowFunc = func() time.Time { return time.Unix(recoveryEpoch, 0) }
	trigger := map[string]string{
		"approvalBefore": "BEFORE UPDATE OF consumed_by_effect_id ON approvals",
		"approvalAfter":  "AFTER UPDATE OF consumed_by_effect_id ON approvals",
		"reserve":        "AFTER INSERT ON usage_ledger",
		"commit":         "AFTER UPDATE OF status ON external_effects WHEN NEW.status='dispatched_unknown'",
	}[cut]
	if trigger != "" {
		mustExecBoundary(t, s.DB(), "CREATE TEMP TRIGGER crash "+trigger+" BEGIN SELECT stop_at_cut(); END")
	}
	t.Fatalf("crash point not reached: %v", recoveryAttempt(t, s, path, cut, amount))
}

func recoveryFixture(t *testing.T, depth int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wal.db")
	s := boundaryStore(t, path)
	db := s.DB()
	mustExecBoundary(t, db, "PRAGMA journal_mode=WAL")
	for i := 0; i < depth; i++ {
		key := fmt.Sprintf("prefix-%d", i)
		mustExecBoundary(t, db, historyEffect, key, nil, "manual", key, nil, "prepared")
	}
	mustExecBoundary(t, db, strings.Replace(historyApproval, "'hash'", "?", 1), "a", nil, "manual", fmt.Sprintf("%x", sha256.Sum256([]byte("{}"))), "pending")
	mustExecBoundary(t, db, "UPDATE approvals SET status='approved',decided_by_principal='human:owner',decided_at=1,auth_assurance='session_token' WHERE approval_id='a'")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func recoveryCell(t *testing.T, cut string, depth int, amount int64) (string, string) {
	t.Helper()
	path := recoveryFixture(t, depth)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryChild240$")
	cmd.Env = append(os.Environ(), "LEANREIN_CRASH_DB="+path, "LEANREIN_CRASH_CUT="+cut, fmt.Sprintf("LEANREIN_CRASH_AMOUNT=%d", amount))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 86 {
		t.Fatalf("%s: %v %s", cut, err, out)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := s.DB()
	var committed, consumed, ledger int
	if err = db.QueryRow(`SELECT (SELECT count(*) FROM external_effects WHERE effect_id='e'),
 (SELECT count(*) FROM approvals WHERE consumed_by_effect_id='e'),(SELECT count(*) FROM usage_ledger)`).Scan(&committed, &consumed, &ledger); err != nil || committed != consumed || committed != ledger {
		t.Fatal("partial commit", cut, err, committed, consumed, ledger)
	}
	now := int64(recoveryEpoch + 120)
	s.NowFunc = func() time.Time { return time.Unix(now, 0) }
	ctx := context.Background()
	if _, n, e := s.RecoverStaleRunsAndLeases(ctx, 60); e != nil || n != 0 {
		t.Fatal("early recovery", n, e)
	}
	now++
	for i := 0; i < 2; i++ {
		if _, _, err = s.RecoverStaleRunsAndLeases(ctx, 60); err != nil {
			t.Fatal(err)
		}
	}
	if err = recoveryAttempt(t, s, path, "", amount); (err == nil) != (committed == 0) {
		t.Fatal("retry fence", cut, err)
	}
	return recoveryProjection(t, s, path, depth, committed, cut, amount)
}

func recoveryProjection(t *testing.T, s *Store, path string, depth, committed int, cut string, amount int64) (string, string) {
	t.Helper()
	db := s.DB()
	var err error
	var effect, state string
	var settled int64
	var other, reserved int
	if err = db.QueryRow(`SELECT e.status,u.state,u.settled_micro_usd,
 (SELECT count(*) FROM external_effects WHERE effect_id LIKE 'prefix-%' AND status='prepared'),
 (SELECT count(*) FROM usage_ledger WHERE state='reserved')
 FROM external_effects e JOIN approvals a ON a.consumed_by_effect_id=e.effect_id JOIN usage_ledger u ON u.reservation_id='r'
 WHERE e.effect_id='e' AND a.approval_id='a'`).Scan(&effect, &state, &settled, &other, &reserved); err != nil || other != depth || reserved != 0 {
		t.Fatal("recovery", err, other, reserved)
	}
	count := func(ext string) int {
		b, err := os.ReadFile(path + ext)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return len(b)
	}
	calls, sends := count(".calls"), count(".sends")
	cause := "none"
	if effect != "confirmed" {
		cause = "receipt"
		if sends == 0 {
			cause = "intent"
		}
	}
	if cut == "control" {
		if calls != 1 || sends != 1 || effect != "confirmed" || state != "settled" || settled != amount {
			t.Fatal("invalid uninterrupted execution", calls, sends, effect, state, settled)
		}
		return "", ""
	}
	if sends > 1 || calls != 2 {
		t.Fatal("unexpected attempts or sends", calls, sends)
	}
	return fmt.Sprintf("%s,%d,%d,%d", cut, amount, calls, sends), fmt.Sprintf("%d,%s,%s,%d,%d,%s,1,absorbed", committed, effect, state, settled, sends, cause)
}

func TestRecovery240(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build oracle")
	}
	rng := rand.New(rand.NewSource(240))
	// Pair each injected history with an uninterrupted execution using
	// the same amount and prefix. Compare the durable projection separately
	// from the sink and attempt counts.
	var amounts [10]int64
	for i := range amounts {
		amounts[i] = 1 + rng.Int63n(500)
	}
	for _, depth := range []int{0, 3, 12} {
		for _, amount := range amounts {
			path := recoveryFixture(t, depth)
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			s.NowFunc = func() time.Time { return time.Unix(recoveryEpoch, 0) }
			if err = recoveryAttempt(t, s, path, "", amount); err != nil {
				t.Fatal(err)
			}
			recoveryProjection(t, s, path, depth, 1, "control", amount)
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	var lines, rows []string
	for _, cut := range []string{"approvalBefore", "approvalAfter", "reserve", "commit", "preSend", "sent", "final"} {
		for _, depth := range []int{0, 3, 12} {
			for _, amount := range amounts {
				line, row := recoveryCell(t, cut, depth, amount)
				lines = append(lines, line)
				rows = append(rows, row)
			}
		}
	}
	cmd := exec.Command(bin, "recovery-batch")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	answers := strings.Fields(string(out))
	if len(answers) != len(lines) {
		t.Fatal("missing answers")
	}
	for i, want := range answers {
		if rows[i] != want {
			t.Fatalf("RECOVERY_MISMATCH %s Go/SQLite=%s Lean=%s", lines[i], rows[i], want)
		}
	}
	// A missing commit must change the verdict, even if the final amount
	// happens to match. The duplicate-send control must require review.
	// Replay the exact pre-send cases with their matching pre-commit
	// snapshots. Only the position of the process exit changed.
	for i := 0; i < 3*len(amounts); i++ {
		preCommit := 3*3*len(amounts) + i
		preSend := preCommit + 3*len(amounts)
		if rows[preCommit] == answers[preSend] || !strings.HasPrefix(rows[preCommit], "0,") || !strings.HasPrefix(answers[preSend], "1,") {
			t.Fatal("lost commit accepted", i)
		}
	}
	duplicate := exec.Command(bin, "recovery-batch")
	duplicate.Stdin = strings.NewReader("sent,10,2,2\n")
	got, err := duplicate.Output()
	if err != nil || !strings.HasSuffix(string(got), ",1,review\n") {
		t.Fatal("duplicate send missed", err, string(got))
	}
	t.Logf("%d WAL crash/retry cells and 30 controls", len(lines))
}
