package store

import (
	"context"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// SessionIndex returns one ordered row per run, including conversations without a run.
func (s *Store) SessionIndex(ctx context.Context, project string) ([]map[string]string, error) {
	rows, err := s.DB().QueryContext(ctx, `
		SELECT s.id, s.title, coalesce(s.parent_session_id,''), coalesce(r.run_id,''), coalesce(r.status,'')
		FROM sessions s LEFT JOIN runs r ON r.session_id=s.id AND r.billing_project_id=s.project_id
		WHERE s.project_id=? ORDER BY s.updated_at DESC, s.id, r.started_at DESC, r.run_id`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []map[string]string{}
	for policy.CanContinueBoundedScan(len(list), policy.MaxScanRows) && rows.Next() {
		var id, title, parent, run, state string
		if err := rows.Scan(&id, &title, &parent, &run, &state); err != nil {
			return nil, err
		}
		list = append(list, map[string]string{"session_id": id, "title": title, "parent_session_id": parent, "run_id": run, "status": state})
	}
	return list, rows.Err()
}
