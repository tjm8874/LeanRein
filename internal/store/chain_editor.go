package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// CheckInitialChainEditor reads both facts in the insertion transaction.
// Both Go callers supply an editor ID. A missing role cannot equal lead_editor,
// while an absent connector imposes no constraint on the submitted family.
func CheckInitialChainEditor(ctx context.Context, tx *sql.Tx, session, lead, family string) error {
	var role, model sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT
		(SELECT collab_role FROM space_members WHERE session_id = ? AND principal_id = ?),
		(SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id
		 WHERE p.principal_id = ?)`, session, lead, lead).Scan(&role, &model)
	if err != nil {
		return err
	}
	if !policy.CanSetChainEditor(false, false, true, model.Valid, "", lead, role.String, model.String, family, 0, 1) {
		return errors.New("lead_editor_principal_id must be space lead_editor and lead_model_family must match connector")
	}
	return nil
}

// CheckCollabRound reads the bindings in the same transaction as the insert.
// A missing binding and a recorded empty family have different meanings.
func CheckCollabRound(ctx context.Context, tx *sql.Tx, chain, lead, family string) error {
	var editor, chainFamily, model, prior sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT
		(SELECT lead_editor_principal_id FROM collab_chains WHERE chain_id = ?1),
		(SELECT lead_model_family FROM collab_chains WHERE chain_id = ?1),
		(SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id
		 WHERE p.principal_id = ?2),
		(SELECT model_family FROM run_model_families WHERE chain_id = ?1 AND principal_id = ?2)`,
		chain, lead).Scan(&editor, &chainFamily, &model, &prior)
	if err == nil && !policy.CanWriteCollabRound(false, editor.Valid, model.Valid, prior.Valid,
		lead, editor.String, family, chainFamily.String, model.String, prior.String) {
		return errors.New("collab_rounds lead_principal_id and lead_model_family must match chain lead and bound model family")
	}
	return err
}

// CheckReviewVerdict validates a single snapshot. An unbound family is
// distinct from a recorded empty family. A connector takes precedence.
func CheckReviewVerdict(ctx context.Context, tx *sql.Tx, chain string, round int, target, reviewer, family, verdict string, p0, p1 int) error {
	var role, lead string
	var model sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT sm.collab_role,r.lead_principal_id,COALESCE(pc.model_family,rm.model_family)
 FROM collab_chains c JOIN collab_rounds r ON r.chain_id=c.chain_id
 JOIN space_members sm ON sm.session_id=c.session_id AND sm.project_id=c.project_id
 JOIN principals p ON p.principal_id=sm.principal_id
 LEFT JOIN peer_connectors pc ON pc.connector_id=p.connector_id
 LEFT JOIN run_model_families rm ON rm.chain_id=c.chain_id AND rm.principal_id=p.principal_id
 WHERE c.chain_id=? AND r.round_no=? AND r.target_sha256=? AND p.principal_id=?`, chain, round, target, reviewer).Scan(&role, &lead, &model)
	if err != nil {
		return err
	}
	if !policy.CanSubmitReviewVerdict(role == "reviewer", lead == reviewer, model.Valid && family == model.String, verdict == "approve", p0 > 0, p1 > 0) {
		return errors.New("review verdict violates role, independence, model family or finding constraints")
	}
	return nil
}
