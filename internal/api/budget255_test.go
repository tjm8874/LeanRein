package api

import (
	"errors"
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
)

func dispatch255(t *testing.T, s *store.Store, id string, amount, limit int64) error {
	t.Helper()
	_, err := s.PrepareReserveAndDispatchPeerAtomic(t.Context(), store.PeerDispatchSpec{
		EffectID: "e" + id, ProjectID: "default", SessionID: "sess-default", ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", IdempotencyKey: "key" + id, PayloadJSON: "{}",
	}, store.ReserveRequest{ReservationID: id, ProjectID: "default", PrincipalID: "human:owner", EndpointID: "local-qwen4", Model: "qwen", ReserveMicroUSD: amount, ServerOwnerCap: limit})
	return err
}

// LeanRein.RelationalSqlSpec.update_preserves_authorization
// LeanRein.RelationalSqlSpec.unknown_charges_original
// LeanRein.Bridge.settlement_amount_sound
func TestBudget255(t *testing.T) {
	s := newAPITestRig(t).st
	if err := dispatch255(t, s, "r1", 2, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.FinalizePeerDispatchAtomic(t.Context(), "er1", "r1", "dispatched_unknown", "", 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := dispatch255(t, s, "r2", 1, 2); !errors.Is(err, store.ErrBudgetExceeded) {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE usage_ledger SET reserved_micro_usd=1, settled_micro_usd=1 WHERE reservation_id='r1'"); err == nil {
		t.Error("both amounts reduced")
	}
	if err := dispatch255(t, s, "r3", 1, 2); !errors.Is(err, store.ErrBudgetExceeded) {
		t.Errorf("extra reservation: %v", err)
	}
	if err := dispatch255(t, s, "r4", 2, 4); err != nil {
		t.Fatal(err)
	}
	if err := s.FinalizePeerDispatchAtomic(t.Context(), "er4", "r4", "confirmed", "ok", 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	report, err := s.GetUsageReport(t.Context(), "default")
	if err != nil || report.SettledMicroUSD != 3 || report.ReservedMicro != 0 {
		t.Fatal(report, err)
	}
}

func TestBinding247(t *testing.T) {
	for _, route := range []string{"omitted", "standalone", "unbound-effect"} {
		t.Run(route, func(t *testing.T) {
			s := newAPITestRig(t).st
			ctx := t.Context()
			if err := dispatch255(t, s, "r", 2, 10); err != nil {
				t.Fatal(err)
			}
			finish := func(e, r string) error { return s.FinalizePeerDispatchAtomic(ctx, e, r, "confirmed", "ok", 1, 0, 0) }
			var err error
			switch route {
			case "omitted":
				err = finish("", "r")
			case "standalone":
				err = s.SettleReservation(ctx, "r", 1, 0, 0, 0, false)
			case "unbound-effect":
				if e := dispatch255(t, s, "other", 2, 10); e != nil {
					t.Fatal(e)
				}
				if _, e := s.DB().Exec("UPDATE external_effects SET external_receipt_id=NULL WHERE effect_id='eother'"); e != nil {
					t.Fatal(e)
				}
				err = finish("eother", "r")
			}
			if err == nil {
				t.Error("accepted settlement without matching effect")
			}
			if err = finish("er", "r"); err != nil {
				t.Fatal(err)
			}
			if finish("er", "r") == nil {
				t.Fatal("duplicate settlement")
			}
			if err = s.Reserve6Tier(ctx, store.ReserveRequest{ReservationID: "free", ProjectID: "default", ReserveMicroUSD: 1, ServerOwnerCap: 10}); err != nil {
				t.Fatal(err)
			}
			if err = finish("", "free"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRecovery253(t *testing.T) {
	s := newAPITestRig(t).st
	ctx := t.Context()
	for i, prefix := range []string{"res", "reS", "rEs", "rES", "Res", "ReS", "REs", "RES"} {
		id := string(rune('a' + i))
		if err := dispatch255(t, s, id, 2, 30); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB().Exec("UPDATE external_effects SET external_receipt_id=?,lease_expires_at=? WHERE effect_id=?", prefix+":"+id, s.Now().Unix()-1, "e"+id); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int64{1, 0} {
		_, got, err := s.RecoverStaleRunsAndLeases(ctx, 60)
		if err != nil || got != want {
			t.Fatal("recovery count", got, err)
		}
		var n int
		if err := s.DB().QueryRow("SELECT count(*) FROM usage_ledger WHERE (reservation_id='a' AND state='settled_uncancelable_unknown' AND settled_micro_usd=2) OR (reservation_id!='a' AND state='reserved')").Scan(&n); err != nil || n != 8 {
			t.Fatal("recovery ledger mismatch", n, err)
		}
	}
}

func TestRecoveryRollback253(t *testing.T) {
	s := newAPITestRig(t).st
	for _, id := range []string{"a", "b"} {
		if err := dispatch255(t, s, id, 1, 10); err != nil {
			t.Fatal(err)
		}
	}
	// Fail after the first pair has changed, before the transaction can commit.
	if _, err := s.DB().Exec(`UPDATE external_effects SET lease_expires_at=1;
        CREATE TEMP TRIGGER interrupt_second BEFORE UPDATE ON usage_ledger
        WHEN EXISTS (SELECT 1 FROM usage_ledger WHERE state!='reserved')
        BEGIN SELECT RAISE(ABORT,'interrupted'); END;`); err != nil {
		t.Fatal(err)
	}
	runs, effects, err := s.RecoverStaleRunsAndLeases(t.Context(), 60)
	if err == nil || runs != 0 || effects != 0 {
		t.Fatal("rollback count", runs, effects, err)
	}
	if _, err = s.DB().Exec("DROP TRIGGER interrupt_second"); err != nil {
		t.Fatal(err)
	}
	if _, effects, err = s.RecoverStaleRunsAndLeases(t.Context(), 60); err != nil || effects != 2 {
		t.Fatal(effects, err)
	}
}

// LeanRein.HoldLifecycleSpec.no_over_capture
// LeanRein.HoldLifecycleSpec.terminal_hold_irreversible
// LeanRein.HoldLifecycleSpec.idempotent_retry_preserves_state
// LeanRein.RelationalSqlSpec.paid_contribution
func TestBudgetHTTP258(t *testing.T) {
	r := newAPITestRig(t)
	post := func(path string, body any, want int) {
		t.Helper()
		status, data, _ := r.callJSON("POST", "/api/v1/budget/"+path, body, nil)
		if status != want {
			t.Fatal(path, status, data)
		}
	}
	report := func(status int, paid, held float64) {
		t.Helper()
		got, data, _ := r.callJSON("GET", "/api/v1/usage", nil, nil)
		if got != status {
			t.Fatal(got, data)
		}
		if status == 200 {
			row := data["usage_report"].(map[string]any)
			if row["settled_micro_usd"] != paid || row["reserved_micro_usd"] != held {
				t.Fatal(row)
			}
		}
	}
	report(200, 0, 0)
	req := store.ReserveRequest{ReservationID: "h", ReserveMicroUSD: 5}
	post("reserve", req, 200)
	post("reserve", req, 409)
	report(200, 0, 5)
	post("settle", map[string]any{"reservation_id": "h", "actual_micro_usd": 8, "input_tokens": 1}, 200)
	post("settle", map[string]any{"reservation_id": "h", "actual_micro_usd": 0}, 409)
	report(200, 5, 0)
	if err := dispatch255(t, r.st, "peer", 2, 20); err != nil {
		t.Fatal(err)
	}
	post("settle", map[string]any{"reservation_id": "peer", "actual_micro_usd": 0}, 409)
	report(200, 5, 2)
	if _, err := r.st.DB().Exec("UPDATE usage_ledger SET input_units=9223372036854775807 WHERE reservation_id='peer'"); err != nil {
		t.Fatal(err)
	}
	report(500, 0, 0)
	if _, err := r.st.DB().Exec("UPDATE usage_ledger SET input_units=0 WHERE reservation_id='peer'"); err != nil {
		t.Fatal(err)
	}
	report(200, 5, 2)
}
