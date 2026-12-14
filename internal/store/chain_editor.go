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
