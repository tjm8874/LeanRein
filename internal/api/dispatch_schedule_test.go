package api

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
)

// No network or wall-clock waits. Deliver or interrupt an HTTP response
// on either side of the same lease boundary, before or after recovery.
type transport253 struct {
	delay       time.Duration
	interrupted bool
}

func (tr transport253) RoundTrip(req *http.Request) (*http.Response, error) {
	time.Sleep(tr.delay)
	if tr.interrupted {
		return nil, errors.New("response interrupted")
	}
	return &http.Response{StatusCode: 200, Body: http.NoBody, Request: req}, nil
}

func TestSchedule253(t *testing.T) {
	for _, seconds := range []int{119, 120, 121} {
		for _, interrupt := range []bool{false, true} {
			for _, recoverFirst := range []bool{false, true} {
				name := fmt.Sprintf("delay%d/interrupted%t/recoverFirst%t", seconds, interrupt, recoverFirst)
				t.Run(name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						s, err := store.Open(":memory:")
						if err != nil {
							t.Fatal(err)
						}
						defer s.Close()
						ctx := t.Context()
						if err = s.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default"}); err != nil {
							t.Fatal(err)
						}
						if err = dispatch255(t, s, "h", 7, 7); err != nil {
							t.Fatal(err)
						}
						client := http.Client{Transport: transport253{time.Duration(seconds) * time.Second, interrupt}}
						res, err := client.Get("https://test.invalid/peer")
						if (err != nil) != interrupt {
							t.Fatal(err)
						}
						if res != nil {
							res.Body.Close()
						}
						recover := func() {
							t.Helper()
							if _, _, err := s.RecoverStaleRunsAndLeases(ctx, 60); err != nil {
								t.Fatal(err)
							}
						}
						if recoverFirst {
							recover()
						}
						outcome := "confirmed"
						if interrupt {
							outcome = "dispatched_unknown"
						}
						if seconds > 120 && !recoverFirst {
							if err := s.FinalizePeerDispatchAtomic(ctx, "eh", "h", "pre_send_failed", "", 0, 0, 0); err == nil {
								t.Fatal("expired lease allowed refund")
							}
						}
						err = s.FinalizePeerDispatchAtomic(ctx, "eh", "h", outcome, "", 3, 0, 0)
						if (err == nil) != (seconds <= 120 || interrupt && !recoverFirst) {
							t.Fatal("lease settlement", seconds, err)
						}
						recover()
						recover()
						var state string
						var paid int
						if err = s.DB().QueryRow("SELECT state,settled_micro_usd FROM usage_ledger WHERE reservation_id='h'").Scan(&state, &paid); err != nil {
							t.Fatal(err)
						}
						if interrupt || seconds > 120 {
							if state != "settled_uncancelable_unknown" || paid != 7 {
								t.Fatal(state, paid)
							}
						} else if state != "settled" || paid != 3 {
							t.Fatal(state, paid)
						}
					})
				})
			}
		}
	}
}
