package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// RecordReleaseRecheck verifies the trigger's effect before the caller commits.
// An inconsistent stage or smoke result rolls back the recheck as well.
func RecordReleaseRecheck(ctx context.Context, tx *sql.Tx, id, releaseID, platform, observedSHA, status string, checkedAt int64) (string, string, error) {
	query := "SELECT release_stage, post_release_smoke_status FROM release_ledgers WHERE release_id = ?"
	var prevStage, prevSmoke string
	if err := tx.QueryRowContext(ctx, query, releaseID).Scan(&prevStage, &prevSmoke); err != nil {
		return "", "", err
	}
	yank := policy.ShouldYankRelease(prevStage, status)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO release_rechecks(recheck_id, release_id, target_platform, observed_sha256, check_status, checked_at)
		 VALUES (?, ?, ?, ?, ?, ?)`, id, releaseID, platform, observedSHA, status, checkedAt); err != nil {
		return "", "", err
	}
	var stage, smoke string
	if err := tx.QueryRowContext(ctx, query, releaseID).Scan(&stage, &smoke); err != nil {
		return "", "", err
	}
	if !policy.MatchesReleaseRecheck(yank, prevStage, prevSmoke, stage, smoke) {
		return "", "", errors.New("release recheck disagrees with the release policy")
	}
	return stage, smoke, nil
}
