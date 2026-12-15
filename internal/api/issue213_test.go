package api

import (
	"os"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

func TestIssue213Cancel(t *testing.T) {
	for _, delta := range []time.Duration{-1, 0, 1} {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			st, e := store.Open(":memory:")
			if e != nil {
				t.Fatal(e)
			}
			defer st.Close()
			if e = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default", RootPath: t.TempDir()}); e != nil {
				t.Fatal(e)
			}
			d := issueDB{t, &apiTestRig{st: st}}
			d.run("r")
			d.must(reserve204, "before", "r")
			d.must(effect204, "e", "r", "r", "k", nil, "prepared")
			d.must("UPDATE external_effects SET external_receipt_id='res:before'")
			d.must("CREATE TEMP TABLE refunds(n INT)")
			d.must("CREATE TEMP TRIGGER count_refunds AFTER UPDATE OF state ON usage_ledger WHEN NEW.state='refunded' BEGIN INSERT INTO refunds VALUES(1); END")
			dispatched := make(chan error, 1)
			go func() {
				<-time.After((2 + delta) * time.Second)
				dispatched <- st.MarkEffectDispatched(ctx, "e", "before")
			}()
			synctest.Wait()
			<-time.After(2 * time.Second)
			first, e := run.CancelRun(ctx, st, "default", "r", "original")
			if e != nil {
				t.Fatal(e)
			}
			sent := <-dispatched == nil
			synctest.Wait()
			again, e := run.CancelRun(ctx, st, "default", "r", "repeat")
			if e != nil || again.StopReason != "original" || first.Status != "cancelled" || again.CanceledEffects != 0 {
				t.Fatal(again, e)
			}
			var refunds int
			var state, status string
			if e = st.DB().QueryRow("SELECT (SELECT count(*) FROM refunds),state,status FROM usage_ledger CROSS JOIN external_effects").Scan(&refunds, &state, &status); e != nil {
				t.Fatal(e)
			}
			if (delta < 0 && !sent) || (delta > 0 && sent) || (sent && (refunds != 0 || state != "reserved" || status != "dispatched_unknown")) || (!sent && (refunds != 1 || state != "refunded" || status != "canceled_before_dispatch")) {
				t.Fatal(delta, sent, refunds, state, status)
			}
		})
	}
}

// LeanRein.SSOTIr.signing_deadline distinguishes challenge expiry from approval consumption.
// The signed, single-use boundary is exercised by store.TestIssue213Signing.
func TestIssue213SigningOracle(t *testing.T) {
	if _, e := os.Stat("../../spec/.lake/build/bin/leanrein-oracle"); os.IsNotExist(e) {
		t.Skip("build spec with lake build for oracle parity")
	}
	out, err := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "signing-boundary", "10", "10", "30", "10").Output()
	if err != nil || string(out) != "true\n" {
		t.Fatal(string(out), err)
	}
}

// LeanRein.WebPilot.login_active, LeanRein.WebPilot.replay, LeanRein.WebPilot.owned_write
func TestIssue214HTTP(t *testing.T) {
	if _, e := os.Stat("../../spec/.lake/build/bin/leanrein-oracle"); os.IsNotExist(e) {
		t.Skip("build spec with lake build for oracle parity")
	}
	if out, err := exec.Command("python3", "-B", "../../examples/web-pilot/check.py").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
}
