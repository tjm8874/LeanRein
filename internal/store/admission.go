package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// AdmitTool projects local authority and order in one writer transaction.
// Audit spans deliberately omit prompts, tokens, payloads and untrusted IDs.
func (s *Store) AdmitTool(ctx context.Context, project, caller, tool, run string, writes, bounded, bound bool) bool {
	allowed := false
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var role string
		var ordered bool
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE((SELECT role FROM project_members WHERE project_id=? AND principal_id=? AND revoked_at IS NULL),''), ?='' OR EXISTS(SELECT 1 FROM runs WHERE billing_project_id=? AND run_id=?)", project, caller, run, project, run).Scan(&role, &ordered); err != nil {
			return err
		}
		writer := role == "owner" || role == "admin" || role == "member"
		member := writer || role == "reviewer"
		bits := 0
		for i, fact := range []bool{member, writer, ordered, writes, bounded, bound} {
			if fact {
				bits |= 1 << i
			}
		}
		allowed = policy.MCPAdmission[bits] == '1'
		status := "denied"
		if allowed {
			status = "admitted"
		}
		if !ordered {
			run = ""
		}
		facts, err := json.Marshal(map[string]any{"project": project, "principal": caller, "sop_mask": bits})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO run_spans(span_id,run_id_audit,kind,tool_name,sampling_json,status,started_at,ended_at) VALUES(lower(hex(randomblob(16))),?,'tool_call',?,?,?,unixepoch(),unixepoch())", run, tool, string(facts), status)
		return err
	})
	return err == nil && allowed
}

// CanResume checks current authority after buffering and before sending any frame.
func (s *Store) CanResume(ctx context.Context, project, principal, session string) bool {
	var active bool
	return s.DB().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sessions s JOIN project_members m ON m.project_id=s.project_id WHERE s.id=? AND s.project_id=? AND m.principal_id=? AND m.revoked_at IS NULL AND m.role IN ('owner','admin','member','reviewer'))", session, project, principal).Scan(&active) == nil && active
}
