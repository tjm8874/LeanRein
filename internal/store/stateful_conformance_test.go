package store

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestStatefulConformance500TracesAgainstLeanOracle (#133) replays 500 seeded stateful
// dispatch/downgrade/settlement/crash-recovery traces through the real Go Store methods
// (`PrepareReserveAndDispatchPeerAtomic`, `FinalizePeerDispatchAtomic`, `RecoverStaleRunsAndLeases`)
// and asserts 100% step-by-step and final-balance agreement with `leanrein-oracle trace-batch`.
func TestStatefulConformance500TracesAgainstLeanOracle(t *testing.T) {
	source, err := os.ReadFile("../../spec/LeanRein/OracleCli.lean")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), `| ["trace-batch"] =>`) {
		t.Fatal("#133 missing trace-batch oracle command")
	}
	oracleBin := filepath.Join("..", "..", "spec", ".lake", "build", "bin", "leanrein-oracle")
	rng := rand.New(rand.NewSource(133))
	caps := []int64{0, 50, 100, 250, 500}
	amts := []int64{0, 25, 60, 100, 150}
	actuals := []int64{0, 10, 40, 120, 300}
	kinds := []string{"dispatch", "dispatch", "downgrade", "restore", "confirm", "unknown", "presend_fail", "crash_recover"}

	type traceSpec struct {
		cap int64
		evs []string
	}
	traces := make([]traceSpec, 500)
	var batchIn strings.Builder
	for i := range traces {
		c := caps[rng.Intn(len(caps))]
		nSteps := 6 + rng.Intn(7)
		evs := make([]string, nSteps)
		for j := 0; j < nSteps; j++ {
			k := kinds[rng.Intn(len(kinds))]
			switch k {
			case "dispatch":
				evs[j] = fmt.Sprintf("dispatch:%d", amts[rng.Intn(len(amts))])
			case "confirm":
				evs[j] = fmt.Sprintf("confirm:%d", actuals[rng.Intn(len(actuals))])
			default:
				evs[j] = k
			}
		}
		traces[i] = traceSpec{cap: c, evs: evs}
		fmt.Fprintf(&batchIn, "%d|%s\n", c, strings.Join(evs, ","))
	}

	cmd := exec.Command(oracleBin, "trace-batch")
	cmd.Stdin = strings.NewReader(batchIn.String())
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("leanrein-oracle trace-batch failed: %v", err)
	}
	oracleLines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(oracleLines) != len(traces) {
		t.Fatalf("expected %d oracle lines, got %d", len(traces), len(oracleLines))
	}

	ctx := context.Background()
	for idx, tr := range traces {
		st, err := Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		curTime := time.Unix(1_700_000_000, 0).UTC()
		st.NowFunc = func() time.Time { return curTime }
		capVal := tr.cap
		if err := st.BootstrapProject(ctx, BootstrapParams{
			ProjectID: "p1", RootPath: t.TempDir(), OwnerID: "human:owner",
			InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyBudget: &capVal,
		}); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		if _, err := st.DB().ExecContext(ctx,
			`INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at)
			 VALUES ('pc1','openrouter','vendor_api','api_key','env:OR','grok','external_cloud','tos',1,1)`,
		); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}

		var activeEff, activeRes string
		gotOks := make([]string, 0, len(tr.evs))
		for stepIdx, tok := range tr.evs {
			parts := strings.SplitN(tok, ":", 2)
			switch parts[0] {
			case "dispatch":
				amt, _ := strconv.ParseInt(parts[1], 10, 64)
				if activeEff != "" {
					gotOks = append(gotOks, "0")
					continue
				}
				effID := fmt.Sprintf("ef-%d-%d", idx, stepIdx)
				resID := fmt.Sprintf("res-%d-%d", idx, stepIdx)
				_, err := st.PrepareReserveAndDispatchPeerAtomic(ctx,
					PeerDispatchSpec{
						EffectID: effID, ProjectID: "p1", SessionID: "sess-p1",
						ConnectorID: "pc1", TargetPeerID: "peer:grok", IdempotencyKey: effID, PayloadJSON: `{"p":"x"}`,
					},
					ReserveRequest{
						ReservationID: resID, ProjectID: "p1", PrincipalID: "human:owner",
						EndpointID: "grok", Model: "grok-4", ReserveMicroUSD: amt,
					},
				)
				if err != nil {
					gotOks = append(gotOks, "0")
				} else {
					activeEff, activeRes = effID, resID
					gotOks = append(gotOks, "1")
				}
			case "downgrade":
				_, _ = st.DB().ExecContext(ctx, "UPDATE projects SET inference_egress='loopback_only', channel_connector_egress='none' WHERE id='p1'")
				gotOks = append(gotOks, "1")
			case "restore":
				_, _ = st.DB().ExecContext(ctx, "UPDATE projects SET inference_egress='cloud_allowed', channel_connector_egress='standard' WHERE id='p1'")
				gotOks = append(gotOks, "1")
			case "confirm":
				act, _ := strconv.ParseInt(parts[1], 10, 64)
				if activeEff == "" {
					gotOks = append(gotOks, "0")
					continue
				}
				if err := st.FinalizePeerDispatchAtomic(ctx, activeEff, activeRes, "confirmed", "grok-4", act, 1, 1); err != nil {
					_ = st.Close()
					t.Fatalf("trace #%d step %d confirm failed unexpectedly: %v", idx, stepIdx, err)
				}
				activeEff, activeRes = "", ""
				gotOks = append(gotOks, "1")
			case "unknown":
				if activeEff == "" {
					gotOks = append(gotOks, "0")
					continue
				}
				if err := st.FinalizePeerDispatchAtomic(ctx, activeEff, activeRes, "dispatched_unknown", "", 0, 0, 0); err != nil {
					_ = st.Close()
					t.Fatalf("trace #%d step %d unknown failed unexpectedly: %v", idx, stepIdx, err)
				}
				activeEff, activeRes = "", ""
				gotOks = append(gotOks, "1")
			case "presend_fail":
				if activeEff == "" {
					gotOks = append(gotOks, "0")
					continue
				}
				if err := st.FinalizePeerDispatchAtomic(ctx, activeEff, activeRes, "pre_send_failed", "", 0, 0, 0); err != nil {
					_ = st.Close()
					t.Fatalf("trace #%d step %d presend_fail failed unexpectedly: %v", idx, stepIdx, err)
				}
				activeEff, activeRes = "", ""
				gotOks = append(gotOks, "1")
			case "crash_recover":
				curTime = curTime.Add(300 * time.Second)
				_, effRec, err := st.RecoverStaleRunsAndLeases(ctx, 300)
				if err != nil {
					_ = st.Close()
					t.Fatalf("trace #%d step %d recover error: %v", idx, stepIdx, err)
				}
				if effRec > 0 {
					activeEff, activeRes = "", ""
					gotOks = append(gotOks, "1")
				} else {
					gotOks = append(gotOks, "0")
				}
			}
		}
		rep, err := st.GetUsageReport(ctx, "p1")
		_ = st.Close()
		if err != nil {
			t.Fatal(err)
		}
		oparts := strings.Split(oracleLines[idx], "|")
		wantOks := oparts[1]
		wantRes, _ := strconv.ParseInt(oparts[2], 10, 64)
		wantSet, _ := strconv.ParseInt(oparts[3], 10, 64)
		if strings.Join(gotOks, ",") != wantOks || rep.ReservedMicro != wantRes || rep.SettledMicroUSD != wantSet {
			t.Fatalf("trace #%d (cap=%d evs=%v) Go+SQLite mismatch vs Lean:\n  Go  : oks=%s res=%d set=%d\n  Lean: oks=%s res=%d set=%d",
				idx, tr.cap, tr.evs, strings.Join(gotOks, ","), rep.ReservedMicro, rep.SettledMicroUSD, wantOks, wantRes, wantSet)
		}
	}
}
