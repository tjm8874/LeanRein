package api

import (
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
)

// LeanRein.StatefulConformance.stale_receipt_rejected
func TestDispatch247(t *testing.T) {
	for _, tc := range []struct{ name, res string }{{"swapped", "r1"}, {"missing", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newAPITestRig(t)
			s := r.st
			ctx := t.Context()
			for _, i := range []string{"1", "2"} {
				_, err := s.PrepareReserveAndDispatchPeerAtomic(ctx, store.PeerDispatchSpec{EffectID: "e" + i, ProjectID: "default", SessionID: "sess-default", ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", IdempotencyKey: "e" + i, PayloadJSON: "{}"}, store.ReserveRequest{ReservationID: "r" + i, ProjectID: "default", PrincipalID: "human:owner", EndpointID: "local-qwen4", Model: "qwen", ReserveMicroUSD: 100, ServerOwnerCap: 10000})
				if err != nil {
					t.Fatal(err)
				}
			}
			finish := func(e, res, receipt string) error {
				return s.FinalizePeerDispatchAtomic(ctx, e, res, "confirmed", receipt, 30, 1, 1)
			}
			if finish("e2", tc.res, "late") == nil {
				t.Fatal("STALE_RECEIPT accepted wrong reservation")
			}
			if s.CompleteEffect(ctx, "e2", "late", true) == nil {
				t.Fatal("STALE_RECEIPT bypassed reservation")
			}
			if err := finish("e2", "r2", "current"); err != nil {
				t.Fatal(err)
			}
			if finish("e2", "", "late") == nil {
				t.Fatal("STALE_RECEIPT replaced final receipt")
			}
			if err := s.FinalizePeerDispatchAtomic(ctx, "e1", "r1", "dispatched_unknown", "", 0, 0, 0); err != nil {
				t.Fatal(err)
			}
			if finish("e1", "", "late") == nil || s.CompleteEffect(ctx, "e1", "late", true) == nil {
				t.Fatal("STALE_RECEIPT bypassed unknown settlement")
			}
			var n int
			if err := s.DB().QueryRow("SELECT count(*) FROM external_effects WHERE effect_id='e2' AND status='confirmed' AND external_receipt_id='current'").Scan(&n); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		})
	}
}
