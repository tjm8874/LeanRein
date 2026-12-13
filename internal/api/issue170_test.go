package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/store"
)

type sessionIndexHTTPResp struct {
	ProjectID  string `json:"project_id"`
	HasMore    bool   `json:"has_more"`
	NextCursor string `json:"next_cursor"`
	Sessions   []struct {
		SessionID string `json:"session_id"`
		RunID     string `json:"run_id"`
		Status    string `json:"status"`
	} `json:"sessions"`
}

// TestIssue170_SessionIndexBoundary is the Real Red->Green regression test for #170.
// It compiles cleanly on base commit 8aeb0214366919c35316c56360e1371b1e602084 and fails
// there with SESSION_LIST_INCOMPLETE when stored rows exceed MaxScanRows (100,000).
// On the fix branch, it traverses keyset pagination across all pages and verifies zero
// duplicates and zero omissions across 99,999 / 100,000 / 100,001 rows, shared
// updated_at timestamps, and sessions with multiple runs.
func TestIssue170_SessionIndexBoundary(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const project = "fieldtest"
	if err := st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: project, RootPath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	srv := Server{Store: st, ProjectID: project}
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	srv.Cfg = cfg
	handler := srv.Handler()
	tok := srv.EnsureAuth().IssueSessionToken("human:owner", 300)
	db := st.DB()

	fetchAllPages := func(limitQuery string) (map[string]bool, int) {
		t.Helper()
		seen := map[string]bool{}
		cursor := ""
		pages := 0
		for {
			pages++
			if pages > 100 {
				t.Fatalf("pagination did not terminate after %d pages", pages)
			}
			u := "http://127.0.0.1:8420/api/v1/sessions"
			q := url.Values{}
			if limitQuery != "" {
				q.Set("limit", limitQuery)
			}
			if cursor != "" {
				q.Set("cursor", cursor)
			}
			if enc := q.Encode(); enc != "" {
				u += "?" + enc
			}
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, u, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("GET %s -> HTTP %d: %s", u, w.Code, w.Body.String())
			}
			var resp sessionIndexHTTPResp
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if resp.ProjectID != project {
				t.Fatalf("wrong project_id %q", resp.ProjectID)
			}
			if len(resp.Sessions) > 100000 {
				t.Fatalf("single page exceeded bounded scan limit 100000: got %d", len(resp.Sessions))
			}
			for _, row := range resp.Sessions {
				if row.SessionID == "" {
					t.Fatalf("empty session_id in page %d", pages)
				}
				key := row.SessionID + "|" + row.RunID
				if seen[key] {
					t.Fatalf("duplicate session/run row %q on page %d", key, pages)
				}
				seen[key] = true
			}
			if !resp.HasMore {
				if resp.NextCursor != "" {
					t.Fatalf("final page has_more=false must emit empty next_cursor, got %q", resp.NextCursor)
				}
				break
			}
			if resp.NextCursor == "" {
				t.Fatalf("has_more=true without next_cursor on page %d", pages)
			}
			cursor = resp.NextCursor
		}
		return seen, pages
	}

	// Phase 1: Exact 99,999 / 100,000 / 100,001 boundary around MaxScanRows
	var start int
	if err := db.QueryRow("SELECT count(*) FROM sessions WHERE project_id=?", project).Scan(&start); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{99999, 100000, 100001} {
		if _, err := db.Exec(`WITH RECURSIVE seq(n) AS (SELECT ? UNION ALL SELECT n+1 FROM seq WHERE n < ?)
			INSERT INTO sessions(id,project_id,owner_principal_id,title,created_at,updated_at)
			SELECT printf('sample-%06d',n),?,'human:owner','sample',n,n FROM seq`, start+1, want, project); err != nil {
			t.Fatal(err)
		}
		start = want
		seen, pages := fetchAllPages("")
		var dbRows int
		if err := db.QueryRow(`SELECT count(*) FROM sessions s LEFT JOIN runs r ON r.session_id=s.id AND r.billing_project_id=s.project_id WHERE s.project_id=?`, project).Scan(&dbRows); err != nil {
			t.Fatal(err)
		}
		if dbRows != want {
			t.Fatalf("invalid fixture: db=%d want=%d", dbRows, want)
		}
		if len(seen) != dbRows {
			t.Fatalf("SESSION_LIST_INCOMPLETE stored=%d unique_returned=%d pages=%d", dbRows, len(seen), pages)
		}
		wantPages := 1
		if want > 100000 {
			wantPages = 2
		}
		if pages != wantPages {
			t.Fatalf("stored=%d expected %d page(s), got %d", want, wantPages, pages)
		}
	}

	// Phase 2: Multi-run sessions + identical updated_at timestamps spanning page boundaries
	// Add 3 sessions with the exact same updated_at (100002), one with 0 runs, one with 2 runs
	// sharing identical started_at, and one with 3 runs spanning distinct/same timestamps.
	const sharedTS = 100002
	for _, sid := range []string{"tie-a-empty", "tie-b-two-runs", "tie-c-three-runs"} {
		if _, err := db.Exec(`INSERT INTO sessions(id,project_id,owner_principal_id,title,created_at,updated_at)
			VALUES (?,?,'human:owner',?,?,?)`, sid, project, sid, sharedTS, sharedTS); err != nil {
			t.Fatal(err)
		}
	}
	runSeeds := []struct {
		runID, sessID string
		startedAt     int64
	}{
		{"run-b-1", "tie-b-two-runs", 500},
		{"run-b-2", "tie-b-two-runs", 500}, // same started_at tie-break by run_id ASC
		{"run-c-1", "tie-c-three-runs", 600},
		{"run-c-2", "tie-c-three-runs", 550},
		{"run-c-3", "tie-c-three-runs", 550},
	}
	for i, rs := range runSeeds {
		if _, err := db.Exec(`INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at)
			VALUES (?,?,'human:owner',?,?,'sha','default',1,0,'none','completed',?)`,
			rs.runID, rs.sessID, project, fmt.Sprintf("ik-170-%d", i), rs.startedAt); err != nil {
			t.Fatal(err)
		}
	}

	// Verify full-dataset retrieval across the 100,000 boundary (now 100,007 rows total!)
	wantKeys := map[string]bool{}
	rows, err := db.Query(`SELECT s.id, coalesce(r.run_id,'')
		FROM sessions s LEFT JOIN runs r ON r.session_id=s.id AND r.billing_project_id=s.project_id
		WHERE s.project_id=?`, project)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sid, rid string
		if err := rows.Scan(&sid, &rid); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		wantKeys[sid+"|"+rid] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	gotAll, pages := fetchAllPages("")
	if len(gotAll) != len(wantKeys) || pages != 2 {
		t.Fatalf("SESSION_LIST_INCOMPLETE with multi-run/tie rows: got=%d want=%d pages=%d", len(gotAll), len(wantKeys), pages)
	}
	for k := range wantKeys {
		if !gotAll[k] {
			t.Fatalf("missing expected (session,run) row %q", k)
		}
	}

	// Also verify tight page size (limit=2) slices right through equal updated_at & multi-run ties cleanly
	stSmall, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer stSmall.Close()
	if err := stSmall.BootstrapProject(ctx, store.BootstrapParams{ProjectID: project, RootPath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	srvSmall := Server{Store: stSmall, ProjectID: project, Cfg: cfg}
	hSmall := srvSmall.Handler()
	tokSmall := srvSmall.EnsureAuth().IssueSessionToken("human:owner", 300)
	dbS := stSmall.DB()
	for _, sid := range []string{"s-tie-1", "s-tie-2", "s-tie-3"} {
		if _, err := dbS.Exec(`INSERT INTO sessions(id,project_id,owner_principal_id,title,created_at,updated_at)
			VALUES (?,?,'human:owner',?,?,?)`, sid, project, sid, 777, 777); err != nil {
			t.Fatal(err)
		}
	}
	for i, rs := range []struct {
		id, sid string
		ts      int64
	}{
		{"r1", "s-tie-1", 100}, {"r2", "s-tie-1", 100}, {"r3", "s-tie-1", 90},
		{"r4", "s-tie-2", 200}, {"r5", "s-tie-2", 200},
	} {
		if _, err := dbS.Exec(`INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at)
			VALUES (?,?,'human:owner',?,?,'sha','default',1,0,'none','completed',?)`,
			rs.id, rs.sid, project, fmt.Sprintf("ik-s-%d", i), rs.ts); err != nil {
			t.Fatal(err)
		}
	}
	// Expected rows: sess-fieldtest(no run) + s-tie-1(3 runs) + s-tie-2(2 runs) + s-tie-3(no run) = 7 rows -> 4 pages at limit=2
	seenSmall := map[string]bool{}
	cur := ""
	smallPages := 0
	for {
		smallPages++
		u := "http://127.0.0.1:8420/api/v1/sessions?limit=2"
		if cur != "" {
			u += "&cursor=" + url.QueryEscape(cur)
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("Authorization", "Bearer "+tokSmall)
		hSmall.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("small page %d HTTP %d: %s", smallPages, w.Code, w.Body.String())
		}
		var resp sessionIndexHTTPResp
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Sessions) > 2 {
			t.Fatalf("limit=2 violated: got %d rows", len(resp.Sessions))
		}
		for _, row := range resp.Sessions {
			k := row.SessionID + "|" + row.RunID
			if seenSmall[k] {
				t.Fatalf("duplicate row %q on small page %d", k, smallPages)
			}
			seenSmall[k] = true
		}
		if !resp.HasMore {
			break
		}
		cur = resp.NextCursor
	}
	if len(seenSmall) != 7 || smallPages != 4 {
		t.Fatalf("small-page keyset pagination mismatch: seen=%d (want 7) pages=%d (want 4)", len(seenSmall), smallPages)
	}

	// Verify invalid cursor & invalid limit are rejected fail-closed with HTTP 400
	for _, badQuery := range []string{"cursor=!!!not-base64!!!", "cursor=e30", "limit=0", "limit=-5", "limit=abc"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8420/api/v1/sessions?"+badQuery, nil)
		req.Header.Set("Authorization", "Bearer "+tokSmall)
		hSmall.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", badQuery, w.Code)
		}
	}
}
