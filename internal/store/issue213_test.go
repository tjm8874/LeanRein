package store

import (
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// LeanRein.SSOTIr.signing_deadline. Query the independent oracle before
// entering the bubble. SQLite unixepoch() itself uses the OS clock.
func TestIssue213Signing(t *testing.T) {
	if _, e := os.Stat("../../spec/.lake/build/bin/leanrein-oracle"); os.IsNotExist(e) {
		t.Skip("build spec with lake build for oracle parity")
	}
	pub, key := generateEd25519PEM(t)
	for _, idle := range []int64{10, 30} {
		for _, delta := range []int64{9, 10, 11} {
			out, e := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "signing-boundary", strconv.FormatInt(delta, 10), strconv.FormatInt(idle, 10), "86400", "10").Output()
			if e != nil {
				t.Fatal(e)
			}
			expected, err := strconv.ParseBool(strings.TrimSpace(string(out)))
			if err != nil {
				t.Fatal(err)
			}
			for _, reject := range []bool{false, true} {
				synctest.Test(t, func(t *testing.T) {
					ctx := context.Background()
					must := func(e error) {
						if e != nil {
							t.Fatal(e)
						}
					}
					st, e := Open(":memory:")
					must(e)
					defer st.Close()
					must(st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p", RootPath: t.TempDir()}))
					must(st.PairDevice(ctx, DeviceRegistration{DeviceID: "d", PrincipalID: "human:owner", DeviceKind: "desktop_cli", DeviceLabel: "test", PublicKeyPEM: pub, VisualDiffCapable: true}))
					must(st.CreatePendingApproval(ctx, PendingApprovalReq{ApprovalID: "a", ProjectID: "p", RequestedBy: "human:owner", ActionScope: "tool_call", ToolName: "t", SideEffectClass: "write_external", TargetResource: "target", CanonicalArgsHash: "hash", CommandPreview: "cmd", RiskScoreBps: 5000, IdleTTLOverride: idle}))
					cp, e := st.IssueChallenge(ctx, "c", "a", "d", 10)
					must(e)
					sig := ed25519.Sign(key, cp.SigningMessage())
					start := time.Now()
					result := make(chan error, 2)
					for i := range 2 {
						go func() {
							<-time.After(time.Duration(delta) * time.Second)
							if reject && i == 1 {
								result <- st.DecideApprovalRejected(ctx, "a", "human:owner")
								return
							}
							_, e := st.ApproveWithDeviceProof(ctx, "a", "human:owner", "d", "c", sig, nil)
							result <- e
						}()
					}
					synctest.Wait()
					if len(result) != 0 {
						t.Fatal("early decision")
					}
					winners := 0
					for range 2 {
						if <-result == nil {
							winners++
						}
					}
					synctest.Wait()
					if time.Since(start) != time.Duration(delta)*time.Second || winners > 1 || (winners == 1) != (expected || reject && delta <= idle) {
						t.Fatalf("ISSUE213_DEADLINE idle=%d delta=%d winners=%d", idle, delta, winners)
					}
					var consumed int
					must(st.DB().QueryRow("SELECT count(*) FROM approval_challenges WHERE consumed_by_approval_id='a'").Scan(&consumed))
					var status string
					must(st.DB().QueryRow("SELECT status FROM approvals WHERE approval_id='a'").Scan(&status))
					if (status == "approved" && (!expected || consumed != 1)) ||
						(status == "rejected" && (!reject || delta > idle || consumed != 0)) ||
						(winners == 0 && (status != "pending" || consumed != 0)) ||
						(winners == 1 && status != "approved" && status != "rejected") {
						t.Fatal("non-atomic challenge", consumed, winners)
					}
				})
			}
		}
	}
}
