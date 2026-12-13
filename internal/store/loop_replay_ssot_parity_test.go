package store_test

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/run"
)

func TestIssue168_169_GuardBoundaries(t *testing.T) {
	// G12: off-by-one loop bound mutation kill (#169)
	if !policy.CanContinueBoundedScan(0, 5) ||
		!policy.CanContinueBoundedScan(4, 5) ||
		policy.CanContinueBoundedScan(5, 5) ||
		policy.CanContinueBoundedScan(0, 0) ||
		policy.CanContinueBoundedScan(-1, 5) ||
		policy.CanContinueProgressScan(0, 5, true) ||
		policy.CanContinueProgressScan(5, 5, false) ||
		policy.CanRetryStep(5, 5, true) ||
		policy.CanRetryStep(0, 5, false) {
		t.Fatal("G12_LOOP_BOUND_OFF_BY_ONE_BROKEN")
	}

	// G13: replay config-fingerprint gate mutation kill (#168)
	fpA := run.ReplayConfigFingerprint(run.ReplayConfig{
		ModelID: "m1", Tools: []string{"b", "a"}, PolicyLockSHA: "lock1", BudgetMicroUSD: 1000, SchemaVersion: "1.19.0",
	})
	fpASame := run.ReplayConfigFingerprint(run.ReplayConfig{
		ModelID: "m1", Tools: []string{"a", "b"}, PolicyLockSHA: "lock1", BudgetMicroUSD: 1000, SchemaVersion: "1.19.0",
	})
	fpB := run.ReplayConfigFingerprint(run.ReplayConfig{
		ModelID: "m2", Tools: []string{"a", "b"}, PolicyLockSHA: "lock1", BudgetMicroUSD: 1000, SchemaVersion: "1.19.0",
	})
	if fpA != fpASame || fpA == fpB ||
		!run.CanCompareReplayFingerprints(fpA, fpASame) ||
		run.CanCompareReplayFingerprints(fpA, fpB) ||
		run.CanCompareReplayFingerprints("", "") {
		t.Fatal("G13_REPLAY_FINGERPRINT_GUARD_BROKEN")
	}
}

func TestIssue168_169_LeanGoLoopAndReplayParity(t *testing.T) {
	// 1. 3-way LoopGuards parity: Lean loop-batch <-> Go policy & run.StepTransition
	var loopLines []string
	var loopWant []string
	for _, limit := range []int{0, 1, 5, 10} {
		for _, avail := range []int{0, 1, 4, 5, 6, 12} {
			steps := 0
			for i := 0; i < avail && policy.CanContinueBoundedScan(steps, limit); i++ {
				steps++
			}
			loopLines = append(loopLines, fmt.Sprintf("run-scan|%d|%d", limit, avail))
			loopWant = append(loopWant, fmt.Sprint(steps))
		}
	}
	for _, limit := range []int{0, 3, 5} {
		for _, tc := range []struct {
			wire string
			ovs  []bool
		}{
			{"", nil},
			{"0,0", []bool{false, false}},
			{"0,1,0", []bool{false, true, false}},
			{"1,0,0", []bool{true, false, false}},
			{"0,0,0,0,0,0", []bool{false, false, false, false, false, false}},
		} {
			visited, ov := 0, false
			for _, hit := range tc.ovs {
				if !policy.CanContinueProgressScan(visited, limit, ov) {
					break
				}
				visited++
				if hit {
					ov = true
				}
			}
			loopLines = append(loopLines, fmt.Sprintf("run-progress|%d|%s", limit, tc.wire))
			loopWant = append(loopWant, fmt.Sprintf("%d,%t", visited, ov))
		}
	}
	for _, capAttempts := range []int{0, 1, 3, 5} {
		for _, tc := range []struct {
			wire string
			rs   []bool
		}{
			{"", nil},
			{"0", []bool{false}},
			{"1,1,1,1,1,1", []bool{true, true, true, true, true, true}},
			{"1,0,1", []bool{true, false, true}},
		} {
			attempts, stop := 0, "completed"
			for _, retryable := range tc.rs {
				if !retryable {
					attempts++
					stop = "halted_non_retryable"
					break
				}
				if !policy.CanRetryStep(attempts, capAttempts, true) {
					stop = "max_retries_exceeded"
					break
				}
				attempts++
			}
			loopLines = append(loopLines, fmt.Sprintf("run-retry|%d|%s", capAttempts, tc.wire))
			loopWant = append(loopWant, fmt.Sprintf("%d,%s", attempts, stop))
		}
	}

	cmdLoop := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "loop-batch")
	cmdLoop.Stdin = strings.NewReader(strings.Join(loopLines, "\n"))
	rawLoop, err := cmdLoop.CombinedOutput()
	if err != nil {
		t.Fatalf("leanrein-oracle loop-batch failed: %v\n%s", err, string(rawLoop))
	}
	gotLoop := strings.Fields(string(rawLoop))
	if len(gotLoop) != len(loopWant) {
		t.Fatalf("loop-batch length mismatch: got %d want %d", len(gotLoop), len(loopWant))
	}
	for i := range loopWant {
		if gotLoop[i] != loopWant[i] {
			t.Fatalf("loop parity mismatch on %s: lean=%s go=%s", loopLines[i], gotLoop[i], loopWant[i])
		}
	}

	// Verify #128-style stall loop halting parity with run.StepTransition
	cfg := run.DefaultLoopConfig()
	st := run.LoopState{Stop: run.StopRunning}
	for step := 1; step <= 12; step++ {
		st = run.StepTransition(cfg, st, run.StepObs{BudgetOK: true, MadeProgress: false})
		if step < policy.StallWarnSteps && (st.WarnedOnce || st.Stop != run.StopRunning) {
			t.Fatalf("premature stall action at step %d: %+v", step, st)
		}
		if step == policy.StallWarnSteps && (!st.WarnedOnce || st.Stop != run.StopRunning) {
			t.Fatalf("expected warning at StallWarnSteps=%d, got %+v", policy.StallWarnSteps, st)
		}
		if step == policy.StallHaltSteps && st.Stop != run.StopLoopDetected {
			t.Fatalf("expected loop_detected at StallHaltSteps=%d, got %+v", policy.StallHaltSteps, st)
		}
	}

	// 2. ReplayAudit parity: Lean replay-batch <-> Go policy/run
	var repLines []string
	var repWant []string
	for _, pair := range [][2]string{{"", ""}, {"fp1", ""}, {"", "fp1"}, {"fp1", "fp2"}, {"fp1", "fp1"}} {
		repLines = append(repLines, fmt.Sprintf("compare|%s|%s", pair[0], pair[1]))
		repWant = append(repWant, fmt.Sprint(run.CanCompareReplayFingerprints(pair[0], pair[1])))
	}
	for _, stStr := range []string{"completed", "cancelled", "failed", "running"} {
		for _, sr := range []string{"", "completed", "waiting_approval", "budget_exhausted", "loop_detected", "max_turns", "max_tool_calls"} {
			for _, dd := range []string{"", "approval", "budget", "egress", "peer_dispatch"} {
				repLines = append(repLines, fmt.Sprintf("classify|%s|%s|%s", stStr, sr, dd))
				repWant = append(repWant, run.ClassifyReplayOutcome(stStr, sr, dd))
			}
		}
	}
	cmdRep := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "replay-batch")
	cmdRep.Stdin = strings.NewReader(strings.Join(repLines, "\n"))
	rawRep, err := cmdRep.CombinedOutput()
	if err != nil {
		t.Fatalf("leanrein-oracle replay-batch failed: %v\n%s", err, string(rawRep))
	}
	gotRep := strings.Fields(string(rawRep))
	if len(gotRep) != len(repWant) {
		t.Fatalf("replay-batch length mismatch: got %d want %d", len(gotRep), len(repWant))
	}
	for i := range repWant {
		if gotRep[i] != repWant[i] {
			t.Fatalf("replay parity mismatch on %s: lean=%s go=%s", repLines[i], gotRep[i], repWant[i])
		}
	}
	t.Logf("%d loop vectors + %d replay vectors agree 3-way (Lean <-> Go)", len(loopLines), len(repLines))
}
