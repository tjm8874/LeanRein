package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/session"
)

type observedFrame struct {
	ID        int64 `json:"id"`
	Deleted   bool  `json:"deleted"`
	Inherited bool  `json:"inherited"`
}
type replayTrace struct {
	Query     *string         `json:"query"`
	Header    *string         `json:"header"`
	Cutoff    int64           `json:"cutoff"`
	Dead      []int64         `json:"dead"`
	Events    []observedFrame `json:"events"`
	Watermark int64           `json:"watermark"`
}

// Check wire framing independently before feeding the observations to Lean.
func readReplay(t *testing.T, r *apiTestRig, suffix string, headers []string, status int) replayTrace {
	t.Helper()
	req, err := http.NewRequest("GET", r.ts.URL+"/api/v1/sessions/child/stream"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.adminToken)
	for _, v := range headers {
		req.Header.Add("Last-Event-ID", v)
	}
	res, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		t.Fatalf("REPLAY_STATUS %q %q: HTTP %d want %d", suffix, headers, res.StatusCode, status)
	}
	tr := replayTrace{Events: []observedFrame{}}
	if status != 200 {
		return tr
	}
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("wrong stream type")
	}
	sc := bufio.NewScanner(res.Body)
	next := func() string {
		if !sc.Scan() {
			t.Fatalf("truncated frame %v", sc.Err())
		}
		return sc.Text()
	}
	for {
		first := next()
		if first == "event: replay_sync" {
			var mark struct {
				W *int64 `json:"watermark_event_id"`
			}
			raw, ok := strings.CutPrefix(next(), "data: ")
			if !ok || json.Unmarshal([]byte(raw), &mark) != nil || mark.W == nil || next() != "" || sc.Scan() || sc.Err() != nil {
				t.Fatal("invalid sync")
			}
			tr.Watermark = *mark.W
			return tr
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(first, "id: "), 10, 64)
		if err != nil || first != fmt.Sprintf("id: %d", id) || next() != "event: session_event" {
			t.Fatal(first)
		}
		var e session.EventRecord
		raw, ok := strings.CutPrefix(next(), "data: ")
		if !ok || json.Unmarshal([]byte(raw), &e) != nil || e.EventID != id || next() != "" || (e.SessionID != "child" && e.SessionID != "sess-default") {
			t.Fatal("invalid event", raw)
		}
		tr.Events = append(tr.Events, observedFrame{id, e.TextContent == "[deleted_by_author]", e.SessionID != "child"})
	}
}

// LeanRein.Bridge.ResolveStreamResumeCursor_refines
// LeanRein.StreamReplayLts.conflict_rejected
// LeanRein.StreamReplayLts.accepted_step
// LeanRein.StreamReplayLts.empty_sync
func TestStreamReplay223(t *testing.T) {
	ctx := context.Background()
	r := newAPITestRig(t)
	appendEvent := func(s string) (int64, error) {
		n, _, err := session.AppendEvent(ctx, r.st, "default", s, "", "user_msg", "event", "owner", 1)
		return n, err
	}
	add := func(s string) int64 {
		n, err := appendEvent(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	p := "sess-default"
	first, dead, cap := add(p), add(p), add(p)
	if err := session.ForkSession(ctx, r.st, p, "child", "fork", cap); err != nil {
		t.Fatal(err)
	}
	hidden := add(p)
	if err := session.DeleteEventWithTombstone(ctx, r.st, dead); err != nil {
		t.Fatal(err)
	}
	visible := []int64{first, cap, add("child")}
	for _, v := range []string{"", "bad", "-1", "%2B1", "9223372036854775808", "1&after_event_id=1", "%zz", "1;foo"} {
		readReplay(t, r, "?after_event_id="+v, nil, 400)
	}
	for _, v := range [][]string{{""}, {"-1"}, {"1", "1"}, {"2"}, {"1.0"}, {"9223372036854775808"}} {
		readReplay(t, r, "?after_event_id=1", v, 400)
	}
	var batch bytes.Buffer
	var expected []string
	put := func(tr replayTrace, verdict string) {
		if err := json.NewEncoder(&batch).Encode(tr); err != nil {
			t.Fatal(err)
		}
		expected = append(expected, verdict)
	}
	rng := rand.New(rand.NewSource(223))
	var prev int64
	for i := 0; i < 224; i++ {
		k := rng.Int63n(visible[len(visible)-1] + 2)
		if i%4 == 0 {
			k = prev
		}
		if i%16 == 0 {
			k = 0
		}
		value := strconv.FormatInt(k, 10)
		var q, h *string
		var headers []string
		suffix := ""
		if i%3 != 0 {
			q = &value
			suffix = "?after_event_id=" + value
		}
		if i%3 != 1 {
			h = &value
			headers = []string{value}
		}
		writing := i%8 == 0
		type result struct {
			id  int64
			err error
		}
		done := make(chan result, 1)
		if writing {
			go func() { id, err := appendEvent("child"); done <- result{id, err} }()
		}
		tr := readReplay(t, r, suffix, headers, 200)
		tr.Query, tr.Header, tr.Cutoff, tr.Dead = q, h, cap, []int64{dead}
		got := []int64{}
		for _, e := range tr.Events {
			got = append(got, e.ID)
		}
		from, _ := slices.BinarySearch(visible, k+1)
		prior := visible[from:]
		if writing {
			w := <-done
			if w.err != nil {
				t.Fatal(w.err)
			}
			visible = append(visible, w.id)
		}
		if !slices.Equal(got, prior) && !slices.Equal(got, visible[from:]) {
			t.Fatalf("incomplete replay at %d: %v want %v", k, got, prior)
		}
		prev = tr.Watermark
		put(tr, "ACCEPT")
		bad := tr
		bad.Watermark++
		put(bad, "REJECT")
		neg := "-1"
		bad = tr
		bad.Query = &neg
		put(bad, "REJECT")
		conflict := strconv.FormatInt(k+1, 10)
		bad = tr
		bad.Query = &value
		bad.Header = &conflict
		put(bad, "REJECT")
		if len(got) > 0 {
			bad = tr
			bad.Events = append(slices.Clone(tr.Events), tr.Events[len(got)-1])
			put(bad, "REJECT")
			bad = tr
			bad.Events = slices.Clone(tr.Events)
			bad.Events[0].Deleted = true
			put(bad, "REJECT")
			bad = tr
			bad.Dead = []int64{got[0]}
			put(bad, "REJECT")
		}
		if len(got) > 1 {
			bad = tr
			bad.Events = slices.Clone(tr.Events)
			bad.Events[0], bad.Events[1] = bad.Events[1], bad.Events[0]
			put(bad, "REJECT")
		}
		if k == 0 {
			for _, id := range []int64{dead, hidden} {
				bad = tr
				bad.Events = []observedFrame{{id, false, true}}
				bad.Watermark = id
				put(bad, "REJECT")
			}
		}
	}
	if tr := readReplay(t, r, "", nil, 200); len(tr.Events) != len(visible) {
		t.Fatal("omitted cursor")
	}
	if tr := readReplay(t, r, "?after_event_id=01", []string{"1"}, 200); tr.Events[0].ID != cap {
		t.Fatal("numeric agreement")
	}
	if tr := readReplay(t, r, "", []string{"9223372036854775807"}, 200); tr.Watermark != 1<<63-1 || len(tr.Events) != 0 {
		t.Fatal("max cursor")
	}
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	cmd := exec.Command(bin, "stream-trace-batch")
	cmd.Stdin = &batch
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != len(expected) {
		t.Fatalf("oracle count %d want %d", len(lines), len(expected))
	}
	for i, v := range lines {
		if v != expected[i] {
			t.Fatalf("trace %d: %s want %s", i, v, expected[i])
		}
	}
	t.Logf("224 continuous replay traces accepted, %d mutations rejected", len(lines)-224)
}
