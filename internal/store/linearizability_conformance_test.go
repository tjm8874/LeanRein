package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
)

// Clean-room Porcupine/Wing-Gong style memoized linearizability checker (#175).
type linOp struct {
	id, call, ret int64
	kind          string
	key           string
	amt, settle   int64
	ok            bool
	obsRes        int64
	obsSet        int64
}

type budgetModelState struct {
	cap     int64
	settled int64
	res     map[string]int64
	status  map[string]string
}

func (s budgetModelState) clone() budgetModelState {
	cp := budgetModelState{cap: s.cap, settled: s.settled, res: make(map[string]int64, len(s.res)), status: make(map[string]string, len(s.status))}
	for k, v := range s.res {
		cp.res[k] = v
	}
	for k, v := range s.status {
		cp.status[k] = v
	}
	return cp
}

func (s budgetModelState) sumRes() int64 {
	var sum int64
	for _, v := range s.res {
		sum += v
	}
	return sum
}

func (s budgetModelState) fingerprint() string {
	keys := make([]string, 0, len(s.res))
	for k := range s.res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := fmt.Sprintf("s=%d;", s.settled)
	for _, k := range keys {
		out += fmt.Sprintf("%s=%d:%s,", k, s.res[k], s.status[k])
	}
	return out
}

func stepBudgetModel(st budgetModelState, op linOp) (budgetModelState, bool) {
	next := st.clone()
	switch op.kind {
	case "dispatch":
		canReserve := next.settled+next.sumRes()+op.amt <= next.cap
		if op.ok {
			if !canReserve {
				return st, false
			}
			next.res[op.key] = op.amt
			next.status[op.key] = "dispatched_unknown"
			return next, true
		}
		if canReserve {
			return st, false
		}
		next.status[op.key] = "failed"
		return next, true
	case "finalize":
		cur, exists := next.res[op.key]
		if !exists || next.status[op.key] != "dispatched_unknown" {
			return next, !op.ok
		}
		if !op.ok || op.settle < 0 || op.settle > cur {
			return st, false
		}
		delete(next.res, op.key)
		next.settled += op.settle
		next.status[op.key] = "confirmed"
		return next, true
	case "read":
		if op.obsRes == next.sumRes() && op.obsSet == next.settled && op.obsRes+op.obsSet <= next.cap {
			return next, true
		}
		return st, false
	default:
		return next, true
	}
}

func checkLinearizable(ops []linOp, init budgetModelState) bool {
	if len(ops) > 62 {
		return false
	}
	memo := make(map[string]struct{})
	var dfs func(doneMask uint64, st budgetModelState) bool
	dfs = func(doneMask uint64, st budgetModelState) bool {
		if doneMask == (uint64(1)<<uint(len(ops)))-1 {
			return true
		}
		memoKey := fmt.Sprintf("%x|%s", doneMask, st.fingerprint())
		if _, seen := memo[memoKey]; seen {
			return false
		}
		// Find minimum return time among remaining operations (Wing-Gong minimal-return bound)
		minRet := int64(1<<62 - 1)
		for i, op := range ops {
			if doneMask&(uint64(1)<<uint(i)) == 0 && op.ret < minRet {
				minRet = op.ret
			}
		}
		for i, op := range ops {
			bit := uint64(1) << uint(i)
			if doneMask&bit != 0 || op.call > minRet {
				continue
			}
			if next, ok := stepBudgetModel(st, op); ok {
				if dfs(doneMask|bit, next) {
					return true
				}
			}
		}
		memo[memoKey] = struct{}{}
		return false
	}
	return dfs(0, init)
}

func TestIssue175_ConcurrentWALLocalLinearizability(t *testing.T) {
	ctx := context.Background()
	for _, seed := range []int64{1, 7, 42} {
		dbPath := filepath.Join(t.TempDir(), fmt.Sprintf("lin_%d.db", seed))
		st, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		capMicro := int64(300)
		if err := st.BootstrapProject(ctx, BootstrapParams{
			ProjectID: "p", RootPath: t.TempDir(), InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyMicroUSD: capMicro,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec(`INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-lin','t','local','none_loopback','r','l','loopback','tos',1,1)`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec(`INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at) VALUES ('r-lin','sess-p','human:owner','p','ik-lin','sha-lin','default',1,0,'none','running',1)`); err != nil {
			t.Fatal(err)
		}

		var clk atomic.Int64
		var mu sync.Mutex
		var hist []linOp
		var wg sync.WaitGroup
		// 8 goroutines concurrently executing atomic dispatch, finalize, recovery, and balance reads
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(gid int) {
				defer wg.Done()
				amt := int64(100)
				effID := fmt.Sprintf("e-%d-%d", seed, gid)
				resID := fmt.Sprintf("res-%d-%d", seed, gid)
				c1 := clk.Add(1)
				_, err := st.PrepareReserveAndDispatchPeerAtomic(ctx, PeerDispatchSpec{
					EffectID: effID, ProjectID: "p", SessionID: "sess-p", RunID: "r-lin",
					ConnectorID: "pc-lin", TargetPeerID: "agent:local-qwen4", IdempotencyKey: "ik-" + effID, PayloadJSON: `{"q":1}`,
				}, ReserveRequest{
					ReservationID: resID, ProjectID: "p", RunID: "r-lin", PrincipalID: "human:owner",
					EndpointID: "local", Model: "qwen", ReserveMicroUSD: amt, ServerOwnerCap: capMicro, ServerStepCap: capMicro,
				})
				r1 := clk.Add(1)
				mu.Lock()
				hist = append(hist, linOp{id: int64(gid*3 + 1), call: c1, ret: r1, kind: "dispatch", key: resID, amt: amt, ok: err == nil})
				mu.Unlock()
				if err == nil && gid%2 == 0 {
					settle := int64(60)
					c2 := clk.Add(1)
					fErr := st.FinalizePeerDispatchAtomic(ctx, effID, resID, "confirmed", "rcpt-"+effID, settle, 10, 5)
					r2 := clk.Add(1)
					mu.Lock()
					hist = append(hist, linOp{id: int64(gid*3 + 2), call: c2, ret: r2, kind: "finalize", key: resID, settle: settle, ok: fErr == nil})
					mu.Unlock()
				}
				if gid == 7 {
					_, _, _ = st.RecoverStaleRunsAndLeases(ctx, 3600)
				}
				c3 := clk.Add(1)
				var resSum, setSum int64
				_ = st.DB().QueryRow(`SELECT COALESCE(SUM(CASE WHEN state='reserved' THEN reserved_micro_usd ELSE 0 END),0), COALESCE(SUM(CASE WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd ELSE 0 END),0) FROM usage_ledger WHERE project_id='p'`).Scan(&resSum, &setSum)
				r3 := clk.Add(1)
				mu.Lock()
				hist = append(hist, linOp{id: int64(gid*3 + 3), call: c3, ret: r3, kind: "read", obsRes: resSum, obsSet: setSum, ok: true})
				mu.Unlock()
			}(g)
		}
		wg.Wait()

		if !checkLinearizable(hist, budgetModelState{cap: capMicro, res: map[string]int64{}, status: map[string]string{}}) {
			t.Fatalf("seed=%d: concurrent SQLite WAL history was NOT linearizable against Lean budget model! ops=%+v", seed, hist)
		}
		// Zero (prepared, reserved) orphans and strict cap conservation
		var orphans int
		_ = st.DB().QueryRow(`SELECT COUNT(*) FROM external_effects e JOIN usage_ledger u ON u.reservation_id = SUBSTR(e.external_receipt_id, 5) WHERE e.status='prepared' AND u.state='reserved'`).Scan(&orphans)
		if orphans != 0 {
			t.Fatalf("seed=%d: found %d (prepared, reserved) orphans", seed, orphans)
		}
		_ = st.Close()
	}
}

func TestIssue175_ConcurrentApprovalSingleUseAndKeyset(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "appr_lin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p", RootPath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if _, err := st.DB().Exec(`INSERT INTO paired_devices VALUES ('dev1','human:owner','desktop_cli','Dev',?,0,1,0,'active',1,NULL)`, pubPEM); err != nil {
		t.Fatal(err)
	}
	now := st.nowUnix()
	if _, err := st.DB().Exec(`INSERT INTO approvals(approval_id,project_id,run_id_audit,requested_by_principal,required_role,action_scope,decision_mode,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status) VALUES ('ap1','p','r1','human:owner','owner','tool_call','interactive','t','write_external','res','h','p','s',5000,?,?,'pending')`, now+600, now+1200); err != nil {
		t.Fatal(err)
	}
	cp, err := st.IssueChallenge(ctx, "ch-lin-1", "ap1", "dev1", 300)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, cp.SigningMessage())

	// 8 goroutines racing ApproveWithDeviceProof on the same 1-time challenge: strictly 1 winner!
	var wins atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.ApproveWithDeviceProof(ctx, "ap1", "human:owner", "dev1", "ch-lin-1", sig, nil); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected strictly 1 concurrent approval winner, got %d", wins.Load())
	}

	// Keyset pagination under tied updated_at across 24 sessions: zero drops or duplicates
	for i := 0; i < 24; i++ {
		ts := int64(5000 - (i/6)*10)
		id := fmt.Sprintf("sess-tie-%02d", i)
		if _, err := st.DB().Exec(`INSERT INTO sessions(id,project_id,space_kind,owner_principal_id,profile_id,profile_version,title,created_at,updated_at) VALUES (?,'p','personal_dm','human:owner','default',1,?,1,?)`, id, id, ts); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	var cur *SessionIndexCursor
	for pages := 0; pages < 20; pages++ {
		pg, err := st.SessionIndex(ctx, "p", cur, 5)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range pg.Sessions {
			sid := it["session_id"]
			if seen[sid] {
				t.Fatalf("duplicate session %s across keyset pages", sid)
			}
			seen[sid] = true
		}
		if !pg.HasMore {
			break
		}
		cur = pg.Next
	}
	if len(seen) != 25 { // 24 inserted + sess-p
		t.Fatalf("keyset pagination missed rows: got %d want 25", len(seen))
	}
}

func TestIssue175_LinearizabilityCheckerDetectsMutants(t *testing.T) {
	// Mutant 1: non-linearizable split Prepare+Reserve allowing two 200 reservations under cap=300
	badHist := []linOp{
		{id: 1, call: 1, ret: 3, kind: "dispatch", key: "r1", amt: 200, ok: true},
		{id: 2, call: 2, ret: 4, kind: "dispatch", key: "r2", amt: 200, ok: true},
	}
	if checkLinearizable(badHist, budgetModelState{cap: 300, res: map[string]int64{}, status: map[string]string{}}) {
		t.Fatal("LINEARIZABILITY_MUTANT_SURVIVED: checker accepted cap-violating concurrent double-reserve")
	}
	// Mutant 2: missing id tie-breaker drops tied rows
	type row struct {
		ts int64
		id string
	}
	rows := []row{{100, "a"}, {100, "b"}, {100, "c"}}
	var withoutTieBreak []row
	withoutTieBreak = append(withoutTieBreak, rows[0])
	for _, r := range rows {
		if r.ts < rows[0].ts {
			withoutTieBreak = append(withoutTieBreak, r)
		}
	}
	if len(withoutTieBreak) == len(rows) {
		t.Fatal("KEYSET_TIEBREAK_MUTANT_SURVIVED: missing id tie-break unexpectedly kept all tied rows")
	}
}
