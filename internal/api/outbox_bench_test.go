package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
)

func benchmarkOutbox(b *testing.B, claim bool) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	if err = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default", ProjectDailyMicroUSD: 100000000}); err != nil {
		b.Fatal(err)
	}
	server := &Server{Store: st}
	spec := store.PeerDispatchSpec{ProjectID: "default", SessionID: "sess-default", ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", PayloadJSON: "{}"}
	if claim {
		for i := 0; i < b.N; i++ {
			spec.EffectID = fmt.Sprint("e", i)
			spec.IdempotencyKey = spec.EffectID
			if _, err = st.PreparePeerDispatch(ctx, spec); err != nil {
				b.Fatal(err)
			}
		}
		if _, err = st.DB().Exec("UPDATE external_effects SET lease_owner=NULL,lease_expires_at=NULL"); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := fmt.Sprint("e", i)
		if claim {
			r := httptest.NewRequest("POST", "/", strings.NewReader(`{"worker_id":"a"}`))
			r.SetPathValue("effect_id", key)
			w := httptest.NewRecorder()
			server.handleClaimOutboxLease(w, r)
			if w.Code != 200 {
				b.Fatal(w.Code)
			}
		} else {
			spec.EffectID = key
			spec.IdempotencyKey = key
			_, err = st.PrepareReserveAndDispatchPeerAtomic(ctx, spec, store.ReserveRequest{ReservationID: key, ProjectID: "default", PrincipalID: "human:owner", EndpointID: "local-qwen4", Model: "qwen", ReserveMicroUSD: 1, ServerOwnerCap: 100000000})
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkOutbox240(b *testing.B) {
	b.Run("claim", func(b *testing.B) { benchmarkOutbox(b, true) })
	b.Run("dispatch", func(b *testing.B) { benchmarkOutbox(b, false) })
}
