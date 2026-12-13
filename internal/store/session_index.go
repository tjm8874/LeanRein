package store

import (
	"context"
	"database/sql"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// SessionIndexCursor identifies the exact 5-tuple total-order boundary of the
// last returned row in SessionIndex so subsequent pages neither duplicate nor
// skip rows across shared updated_at timestamps or multi-run sessions (#170).
type SessionIndexCursor struct {
	UpdatedAt int64  `json:"u"`
	SessionID string `json:"s"`
	HasRun    int    `json:"h"`
	StartedAt int64  `json:"t"`
	RunID     string `json:"r"`
}

// SessionIndexPage is one bounded page of project conversations and runs (#170).
type SessionIndexPage struct {
	Sessions []map[string]string
	HasMore  bool
	Next     *SessionIndexCursor
}

// SessionIndex returns one bounded ordered page per run (including empty
// conversations), capped by policy.CanContinueBoundedScan and policy.MaxScanRows.
func (s *Store) SessionIndex(ctx context.Context, project string, after *SessionIndexCursor, pageLimit int) (SessionIndexPage, error) {
	limit := pageLimit
	if !policy.CanContinueBoundedScan(0, limit) || policy.CanContinueBoundedScan(policy.MaxScanRows, limit) {
		limit = policy.MaxScanRows
	}
	var rows *sql.Rows
	var err error
	if after == nil {
		rows, err = s.DB().QueryContext(ctx, `
			SELECT s.id, s.title, coalesce(s.parent_session_id,''), s.updated_at,
			       CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END,
			       coalesce(r.started_at,0), coalesce(r.run_id,''), coalesce(r.status,'')
			  FROM sessions s LEFT JOIN runs r ON r.session_id=s.id AND r.billing_project_id=s.project_id
			 WHERE s.project_id=?
			 ORDER BY s.updated_at DESC, s.id ASC,
			          CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END DESC,
			          coalesce(r.started_at,0) DESC, coalesce(r.run_id,'') ASC
			 LIMIT ?`, project, limit+1)
	} else {
		rows, err = s.DB().QueryContext(ctx, `
			SELECT s.id, s.title, coalesce(s.parent_session_id,''), s.updated_at,
			       CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END,
			       coalesce(r.started_at,0), coalesce(r.run_id,''), coalesce(r.status,'')
			  FROM sessions s LEFT JOIN runs r ON r.session_id=s.id AND r.billing_project_id=s.project_id
			 WHERE s.project_id=?
			   AND (
			     s.updated_at < ?
			     OR (s.updated_at = ? AND s.id > ?)
			     OR (s.updated_at = ? AND s.id = ? AND (CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END) < ?)
			     OR (s.updated_at = ? AND s.id = ? AND (CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END) = ? AND coalesce(r.started_at,0) < ?)
			     OR (s.updated_at = ? AND s.id = ? AND (CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END) = ? AND coalesce(r.started_at,0) = ? AND coalesce(r.run_id,'') > ?)
			   )
			 ORDER BY s.updated_at DESC, s.id ASC,
			          CASE WHEN r.run_id IS NULL THEN 0 ELSE 1 END DESC,
			          coalesce(r.started_at,0) DESC, coalesce(r.run_id,'') ASC
			 LIMIT ?`,
			project,
			after.UpdatedAt,
			after.UpdatedAt, after.SessionID,
			after.UpdatedAt, after.SessionID, after.HasRun,
			after.UpdatedAt, after.SessionID, after.HasRun, after.StartedAt,
			after.UpdatedAt, after.SessionID, after.HasRun, after.StartedAt, after.RunID,
			limit+1)
	}
	if err != nil {
		return SessionIndexPage{}, err
	}
	defer rows.Close()
	list := []map[string]string{}
	var last SessionIndexCursor
	for policy.CanContinueBoundedScan(len(list), limit) && rows.Next() {
		var id, title, parent, runID, state string
		var updatedAt, startedAt int64
		var hasRun int
		if err := rows.Scan(&id, &title, &parent, &updatedAt, &hasRun, &startedAt, &runID, &state); err != nil {
			return SessionIndexPage{}, err
		}
		list = append(list, map[string]string{"session_id": id, "title": title, "parent_session_id": parent, "run_id": runID, "status": state})
		last = SessionIndexCursor{UpdatedAt: updatedAt, SessionID: id, HasRun: hasRun, StartedAt: startedAt, RunID: runID}
	}
	var next *SessionIndexCursor
	if !policy.CanContinueBoundedScan(len(list), limit) && rows.Next() {
		c := last
		next = &c
	}
	return SessionIndexPage{Sessions: list, HasMore: next != nil, Next: next}, rows.Err()
}
