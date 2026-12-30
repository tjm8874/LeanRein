package mcp

import (
	"context"
	"encoding/json"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/store"
)

func TestQuota253(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(t.Context(), stdioPrincipal{}, "human:owner")
	if err = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p"}); err != nil {
		t.Fatal(err)
	}
	b := &Broker{Store: st, ProjectID: "p", Cfg: cfg}
	check := func(failed bool, paid int64) {
		t.Helper()
		res, _, err := b.handleListModelsAndQuota(ctx, nil, EmptyArgs{})
		if err != nil || res == nil || res.IsError != failed {
			t.Fatalf("expected quota failure=%v, got %+v %v", failed, res, err)
		}
		if !failed {
			var out struct{ Usage *store.UsageReport }
			if err = json.Unmarshal([]byte(res.Content[0].(*sdk.TextContent).Text), &out); err != nil || out.Usage == nil || out.Usage.SettledMicroUSD != paid {
				t.Fatal(out.Usage, err)
			}
		}
	}
	check(false, 0)
	exec := func(stmt string) {
		t.Helper()
		if _, err := st.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO usage_ledger(reservation_id,project_id,run_id_audit,accounting_day_utc,pricing_version,endpoint_id,model,created_at,state,reserved_micro_usd,settled_micro_usd,input_units) VALUES ('a','p','a',date('now'),'v','e','m',0,'settled',7,3,1)")
	check(false, 3)
	exec("INSERT INTO usage_ledger(reservation_id,project_id,run_id_audit,accounting_day_utc,pricing_version,endpoint_id,model,created_at,state,reserved_micro_usd,input_units) VALUES ('b','p','a',date('now'),'v','e','m',0,'reserved',5,9223372036854775806)")
	check(false, 3)
	exec("UPDATE usage_ledger SET input_units=input_units+1 WHERE reservation_id='b'")
	check(true, 0)
	exec("DELETE FROM usage_ledger WHERE reservation_id='b'")
	check(false, 3)
}
