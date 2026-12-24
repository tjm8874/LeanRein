package api

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
	"modernc.org/sqlite"
)

// Crash the handler's process before the UPDATE, inside its transaction or
// after the response. The competing request observes only committed leases.
func TestLeaseRecovery241(t *testing.T) {
	const epoch = 1700000000
	claim := func(s *store.Store, owner string, now int64) int {
		s.NowFunc = func() time.Time { return time.Unix(now, 0) }
		req := httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"worker_id":%q}`, owner)))
		req.SetPathValue("effect_id", "target")
		w := httptest.NewRecorder()
		(&Server{Store: s}).handleClaimOutboxLease(w, req)
		return w.Code
	}
	if path := os.Getenv("LEANREIN_LEASE_CHILD"); path != "" {
		cut := os.Getenv("LEANREIN_LEASE_CUT")
		sqlite.MustRegisterScalarFunction("stop_lease", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) { os.Exit(86); return nil, nil })
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if cut == "before" || cut == "inside" {
			phase := "BEFORE"
			if cut == "inside" {
				phase = "AFTER"
			}
			if _, err = st.DB().Exec("CREATE TEMP TRIGGER stop " + phase + " UPDATE OF lease_owner ON external_effects BEGIN SELECT stop_lease(); END"); err != nil {
				t.Fatal(err)
			}
		}
		if claim(st, "a", epoch) != 200 || cut != "after" {
			t.Fatal("missing lease crash")
		}
		os.Exit(86)
	}
	for _, cut := range []string{"before", "inside", "after"} {
		for _, depth := range []int{0, 3, 12} {
			path := filepath.Join(t.TempDir(), "lease.db")
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default"}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i <= depth; i++ {
				key := fmt.Sprint("prefix-", i)
				if i == depth {
					key = "target"
				}
				if _, err = st.PreparePeerDispatch(ctx, store.PeerDispatchSpec{EffectID: key, ProjectID: "default", SessionID: "sess-default", ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4", IdempotencyKey: key, PayloadJSON: "{}", Unleased: true}); err != nil {
					t.Fatal(err)
				}
			}
			if err = st.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestLeaseRecovery241$")
			cmd.Env = append(os.Environ(), "LEANREIN_LEASE_CHILD="+path, "LEANREIN_LEASE_CUT="+cut)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 86 {
				t.Fatalf("%s: %v %s", cut, err, out)
			}
			st, err = store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			want := 200
			if cut == "after" {
				want = 409
			}
			if got := claim(st, "a", epoch); got != want {
				t.Fatalf("%s retry %d", cut, got)
			}
			if claim(st, "b", epoch+120) != 409 || claim(st, "b", epoch+121) != 200 {
				t.Fatal("lease takeover", cut)
			}
			var n int
			if err = st.DB().QueryRow("SELECT count(*) FROM external_effects WHERE lease_owner IS NULL").Scan(&n); err != nil || n != depth {
				t.Fatal(n, err)
			}
			if err = st.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
