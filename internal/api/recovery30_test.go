package api

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
)

func TestDuplicate253(t *testing.T) {
	for _, scenario := range []string{"new", "legacy_expired", "legacy_mixed"} {
		t.Run(scenario, func(t *testing.T) {
			legacy := scenario != "new"
			s := newAPITestRig(t).st
			ctx := t.Context()
			now := time.Unix(1777777777, 0)
			s.NowFunc = func() time.Time { return now }
			for _, id := range []string{"a", "b"} {
				if err := dispatch255(t, s, id, 2, 30); err != nil {
					t.Fatal(err)
				}
			}
			_, err := s.PreparePeerDispatch(ctx, store.PeerDispatchSpec{EffectID: "ec", ProjectID: "default", SessionID: "sess-default", ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", IdempotencyKey: "keyc", PayloadJSON: "{}"})
			if err != nil {
				t.Fatal(err)
			}
			if legacy {
				expires := now.Add(120 * time.Second)
				if scenario == "legacy_mixed" {
					expires = now.Add(240 * time.Second)
				}
				if _, err = s.DB().Exec("UPDATE external_effects SET status='dispatched_unknown',external_receipt_id='res:a',lease_expires_at=? WHERE effect_id='ec'", expires.Unix()); err != nil {
					t.Fatal(err)
				}
			} else {
				if err = s.MarkEffectDispatched(ctx, "ec", "a"); err == nil {
					t.Fatal("accepted duplicate dispatch")
				}
				if _, err = s.DB().Exec("UPDATE external_effects SET status='canceled_before_dispatch' WHERE effect_id='ec' AND status='prepared'"); err != nil {
					t.Fatal(err)
				}
			}
			now = now.Add(121 * time.Second)
			want := int64(2)
			if legacy {
				want++
			}
			for _, n := range []int64{want, 0} {
				_, got, err := s.RecoverStaleRunsAndLeases(ctx, 60)
				if err != nil || got != n {
					t.Fatal("duplicate recovery", got, n, err)
				}
				var reviewed int64
				err = s.DB().QueryRow("SELECT count(*) FROM external_effects WHERE status='reconcile_required' AND external_receipt_id IN ('reconciled:a','reconciled:b')").Scan(&reviewed)
				if err != nil || reviewed != want {
					t.Fatal(reviewed, err)
				}
				report, err := s.GetUsageReport(ctx, "default")
				if err != nil || report.ReservedMicro != 0 || report.SettledMicroUSD != 4 {
					t.Fatal(report, err)
				}
			}
		})
	}
}

// LeanRein.HoldLifecycleSpec.expired_confirmation
// LeanRein.HoldLifecycleSpec.timely_confirmation
func TestConfirm258(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") != "1" {
		t.Skip("build Lean oracle for parity")
	}
	out, err := exec.Command(bin, "hold-confirm").Output()
	lines := strings.Fields(string(out))
	if err != nil || len(lines) != 66 {
		t.Fatal(string(out), err)
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			var cap, reported, delay, paid, final int64
			var ok bool
			var state, last string
			if _, err := fmt.Sscan(strings.ReplaceAll(line, "|", " "), &cap, &reported, &delay, &ok, &state, &paid, &last, &final); err != nil {
				t.Fatal(err)
			}
			s := newAPITestRig(t).st
			ctx := t.Context()
			now := time.Unix(1777777777, 0)
			s.NowFunc = func() time.Time { return now }
			if err := dispatch255(t, s, "a", cap, 30); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Duration(delay) * time.Second)
			check := func(want string, amount int64) {
				t.Helper()
				var status string
				var actual int64
				err := s.DB().QueryRow("SELECT state,settled_micro_usd FROM usage_ledger WHERE reservation_id='a'").Scan(&status, &actual)
				if err != nil || status != want || actual != amount {
					t.Fatal("hold state", status, actual, err)
				}
			}
			err := s.FinalizePeerDispatchAtomic(ctx, "ea", "a", "confirmed", "receipt", reported, 0, 0)
			if (err == nil) != ok {
				t.Fatal("confirmation result", err)
			}
			check(state, paid)
			for attempt := 0; attempt < 2; attempt++ {
				_, n, err := s.RecoverStaleRunsAndLeases(ctx, 60)
				if err != nil || n > 1 || (n == 1) != (!ok && attempt == 0) {
					t.Fatal(n, err)
				}
				check(last, final)
			}
		})
	}
}
