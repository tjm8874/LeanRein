// Package store manages the serialized pure-Go SQLite 3 kernel ledger
// and checks its tables and triggers against the Lean-generated contract.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
	_ "modernc.org/sqlite"
)

const CurrentSchemaVersion = 95 // v0.9.5

type Store struct {
	db                    *sql.DB
	dbPath                string
	writeM                sync.Mutex
	NowFunc               func() time.Time
	startupReconcileDiffs []ChainBalanceDiff
}

var (
	refDigestOnce          sync.Once
	canonicalTriggerDigest string
	canonicalDigestErr     error
)

func referenceTriggerDigest() (string, error) {
	refDigestOnce.Do(func() {
		mem, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			canonicalDigestErr = err
			return
		}
		defer mem.Close()
		if _, err := mem.Exec(leanrein.SchemaSQL); err != nil {
			canonicalDigestErr = err
			return
		}
		canonicalTriggerDigest, canonicalDigestErr = computeTriggerDigestFromDB(context.Background(), mem)
	})
	return canonicalTriggerDigest, canonicalDigestErr
}

type sqlQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func computeTriggerDigestFromDB(ctx context.Context, db sqlQueryer) (string, error) {
	// Include triggers, tables, and unique/custom indexes in kernel integrity digest (#47-3),
	// excluding SQLite auto/internal tables and FTS5 shadow tables.
	rows, err := db.QueryContext(ctx,
		`SELECT type, name, tbl_name, COALESCE(sql, '')
		   FROM sqlite_master
		  WHERE type IN ('trigger', 'table', 'index')
		    AND name NOT LIKE 'sqlite_%'
		    AND name NOT LIKE 'events_fts_%'
		    AND name NOT LIKE 'topic_share_items_fts_%'
		    AND COALESCE(sql, '') != ''
		  ORDER BY type ASC, name ASC`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	h := sha256.New()
	for scanned := 0; policy.CanContinueBoundedScan(scanned, policy.MaxScanRows) && rows.Next(); scanned++ {
		var kind, name, tbl, sqlText string
		if err := rows.Scan(&kind, &name, &tbl, &sqlText); err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s|%s|%s|%s\n", kind, name, tbl, sqlText)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !filepath.IsAbs(dbPath) {
		abs, err := filepath.Abs(dbPath)
		if err == nil {
			dbPath = abs
		}
	}
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single-connection writer guarantees PRAGMA foreign_keys=ON persists and prevents SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, dbPath: dbPath}
	if err := s.initKernel(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	diffs, err := s.ReconcileChainBalances(context.Background())
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("reconcile chain balances: %w", err)
	}
	s.startupReconcileDiffs = diffs
	return s, nil
}

// StartupReconcileDiffs returns a copy of any collab_chains vs usage_ledger balance
// discrepancies detected during Open() (#148, #149).
func (s *Store) StartupReconcileDiffs() []ChainBalanceDiff {
	if len(s.startupReconcileDiffs) == 0 {
		return nil
	}
	out := make([]ChainBalanceDiff, len(s.startupReconcileDiffs))
	copy(out, s.startupReconcileDiffs)
	return out
}

func (s *Store) ArtifactBase() string {
	if s.dbPath == "" || s.dbPath == ":memory:" {
		return os.TempDir()
	}
	return filepath.Dir(s.dbPath)
}

// Require a live source event. Never serve a detached or tombstoned artifact.
func (s *Store) ToolArtifact(ctx context.Context, project, id string) (string, string, error) {
	var sha string
	var size int
	err := s.db.QueryRowContext(ctx, `SELECT a.sha256,a.byte_size FROM artifacts a JOIN sessions s ON s.project_id=a.project_id
 JOIN events e ON e.session_id=s.id AND json_extract(e.parts_json,'$[0].artifact_id')=a.artifact_id
 WHERE a.artifact_id=? AND a.project_id=? AND a.kind='tool_overflow' AND e.kind='tool_result' AND a.upload_state='ready'
 AND (a.expires_at IS NULL OR a.expires_at>unixepoch())`, id, project).Scan(&sha, &size)
	if err != nil {
		return "", "", err
	}
	root, err := os.OpenRoot(s.ArtifactBase())
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	b, err := root.ReadFile("overflow/" + id)
	if !policy.CanReturnToolArtifact(err == nil, len(b) == size, fmt.Sprintf("%x", sha256.Sum256(b)) == sha) {
		return "", "", fmt.Errorf("invalid artifact")
	}
	return string(b), sha, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DBPath() string {
	return s.dbPath
}

func (s *Store) DB() *sql.DB {
	return s.db
}

// initKernel configures SQLite pragmas and verifies kernel schema integrity (LeanRein.LoopGuards.bounded_scan_terminates).
func (s *Store) initKernel(ctx context.Context) error {
	s.writeM.Lock()
	defer s.writeM.Unlock()

	for _, pragma := range []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	} {
		if _, err := s.db.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("exec %s: %w", pragma, err)
		}
	}
	var fkEnabled int
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fkEnabled); err != nil || fkEnabled != 1 {
		return fmt.Errorf("PRAGMA foreign_keys assertion failed: got %d, err=%v", fkEnabled, err)
	}

	var hasMigrations int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
	).Scan(&hasMigrations)
	if err != nil {
		return fmt.Errorf("probe schema_migrations: %w", err)
	}
	if hasMigrations == 0 {
		if _, err := s.db.ExecContext(ctx, leanrein.SchemaSQL); err != nil {
			return fmt.Errorf("apply embedded db/schema.sql: %w", err)
		}
		if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys = ON;"); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx,
			"INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
			CurrentSchemaVersion, time.Now().Unix(),
		); err != nil {
			return fmt.Errorf("record migration: %w", err)
		}
	} else if _, _, _, _, vErr := s.verifyKernelIntegrityUnlocked(ctx); vErr != nil {
		if mErr := s.migrateLegacyIfKnownUnlocked(ctx); mErr != nil {
			return fmt.Errorf("%v (migration attempt: %w)", vErr, mErr)
		}
	}

	if _, _, _, _, err := s.verifyKernelIntegrityUnlocked(ctx); err != nil {
		return err
	}
	return nil
}

// VerifyKernelIntegrity checks table and trigger counts and the SHA-256 digest
// of trigger, table and index definitions against embedded db/schema.sql (#16, #92).
func (s *Store) VerifyKernelIntegrity(ctx context.Context) (regularTables, totalTables, triggers int, triggerDigest string, err error) {
	s.writeM.Lock()
	defer s.writeM.Unlock()
	return s.verifyKernelIntegrityUnlocked(ctx)
}

func (s *Store) verifyKernelIntegrityUnlocked(ctx context.Context) (int, int, int, string, error) {
	return verifyKernelIntegrityOn(ctx, s.db)
}

func verifyKernelIntegrityOn(ctx context.Context, q sqlQueryer) (int, int, int, string, error) {
	reg, tot, trg, err := schemaCountsOn(ctx, q)
	if err != nil {
		return 0, 0, 0, "", err
	}
	if reg != policy.CanonicalRegularTables || tot != policy.CanonicalTotalTables || trg != policy.CanonicalTriggers {
		return reg, tot, trg, "", fmt.Errorf("kernel schema drift: got (reg=%d, tot=%d, trg=%d), expected (%d, %d, %d)",
			reg, tot, trg, policy.CanonicalRegularTables, policy.CanonicalTotalTables, policy.CanonicalTriggers)
	}
	wantDigest, err := referenceTriggerDigest()
	if err != nil {
		return reg, tot, trg, "", fmt.Errorf("compute reference trigger digest: %w", err)
	}
	gotDigest, err := computeTriggerDigestFromDB(ctx, q)
	if err != nil {
		return reg, tot, trg, "", fmt.Errorf("compute live trigger digest: %w", err)
	}
	if gotDigest != wantDigest {
		return reg, tot, trg, gotDigest, fmt.Errorf("kernel trigger definition tampered: digest=%s want=%s", gotDigest[:12], wantDigest[:12])
	}
	return reg, tot, trg, gotDigest, nil
}

func (s *Store) WithWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.writeM.Lock()
	defer s.writeM.Unlock()

	if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys = ON;"); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

type BootstrapParams struct {
	ProjectID            string
	ProjectName          string
	RootPath             string
	OwnerID              string
	OwnerDisplayName     string
	InferenceEgress      string
	ChannelEgress        string
	ProjectDailyMicroUSD int64
	ProjectDailyBudget   *int64 // Optional explicit budget (distinguishes omitted nil from explicit 0, #101)
}

func (s *Store) BootstrapProject(ctx context.Context, p BootstrapParams) error {
	if p.ProjectID == "" {
		p.ProjectID = "default"
	}
	if p.RootPath == "" {
		p.RootPath = "/workspace/" + p.ProjectID
	}
	if p.ProjectName == "" {
		p.ProjectName = "LeanRein Default Project"
	}
	if p.OwnerID == "" {
		p.OwnerID = "human:owner"
	}
	if p.OwnerDisplayName == "" {
		p.OwnerDisplayName = "Project Owner"
	}
	if p.InferenceEgress == "" {
		p.InferenceEgress = "cloud_allowed"
	}
	if p.ChannelEgress == "" {
		p.ChannelEgress = "standard"
	}
	if p.ProjectDailyBudget != nil {
		if *p.ProjectDailyBudget < 0 {
			return fmt.Errorf("project daily budget cannot be negative: %d", *p.ProjectDailyBudget)
		}
		p.ProjectDailyMicroUSD = *p.ProjectDailyBudget
	} else if p.ProjectDailyMicroUSD <= 0 {
		p.ProjectDailyMicroUSD = 5_000_000
	}
	cfgHash := sha256.Sum256(leanrein.DefaultConfigJSON)
	cfgHex := hex.EncodeToString(cfgHash[:])
	now := time.Now().Unix()

	// Seed fixed bootstrap principals, peers, members, and reviewers (LeanRein.LoopGuards.bounded_scan_terminates).
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		for _, pr := range []struct{ id, kind, name, conn, zone string }{
			{p.OwnerID, "human", p.OwnerDisplayName, "", "loopback"},
			{"system:core", "system", "LeanRein Core", "", "loopback"},
		} {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO principals(principal_id, principal_kind, display_name, connector_id, trust_zone, created_at)
				 VALUES (?, ?, ?, NULL, ?, ?)`,
				pr.id, pr.kind, pr.name, pr.zone, now,
			); err != nil {
				return fmt.Errorf("insert principal %s: %w", pr.id, err)
			}
		}

		// Default local Dual-Resident + OpenRouter multi-family peer connectors
		peers := []struct {
			connID, peerID, display, vendor, transport, auth, credRef, family, zone string
			dailyCap                                                                int64
		}{
			{"local-decision", "agent:local-jev", "Local Jev Qwen3.5-4B", "llama.cpp", "local", "none_loopback", "http://127.0.0.1:8081/v1", "qwen", "loopback", 0},
			{"local-qwen4", "agent:local-qwen4", "Local Qwen4-35B-A3B", "omlx", "local", "none_loopback", "http://127.0.0.1:8082/v1", "qwen", "loopback", 0},
			{"openrouter-grok", "agent:or-grok", "OpenRouter Grok", "openrouter", "vendor_api", "api_key", "keychain:leanrein/openrouter_api_key", "grok", "external_cloud", 2_000_000},
			{"openrouter-gpt", "agent:or-gpt", "OpenRouter GPT", "openrouter", "vendor_api", "api_key", "keychain:leanrein/openrouter_api_key", "gpt", "external_cloud", 2_000_000},
			{"openrouter-claude", "agent:or-claude", "OpenRouter Claude", "openrouter", "vendor_api", "api_key", "keychain:leanrein/openrouter_api_key", "claude", "external_cloud", 2_000_000},
			{"openrouter-gemini", "agent:or-gemini", "OpenRouter Gemini", "openrouter", "vendor_api", "api_key", "keychain:leanrein/openrouter_api_key", "gemini", "external_cloud", 2_000_000},
		}
		// Seed default peer connectors (LeanRein.LoopGuards.bounded_scan_terminates).
		for _, c := range peers {
			// Seed connectors have no ACP owner.
			if !policy.CanBindACPOwner(c.transport == "official_harness_acp", false) {
				return fmt.Errorf("bootstrap connector %s needs a human owner", c.connID)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO peer_connectors(
				   connector_id, vendor, transport, auth_kind, credential_ref, owner_principal_id,
				   agent_card_url, agent_card_jws_kid, model_family, trust_zone, tos_review_ref,
				   rpm_limit, daily_micro_usd_cap, enabled, created_at
				 ) VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, 'leanrein-v0.9.5', 60, ?, 1, ?)`,
				c.connID, c.vendor, c.transport, c.auth, c.credRef, c.family, c.zone, c.dailyCap, now,
			); err != nil {
				return fmt.Errorf("insert connector %s: %w", c.connID, err)
			}
			// INSERT OR IGNORE may have kept a previously configured connector.
			var enabled int
			var zone string
			if err := tx.QueryRowContext(ctx, "SELECT enabled, trust_zone FROM peer_connectors WHERE connector_id=?", c.connID).Scan(&enabled, &zone); err != nil {
				return err
			}
			if !policy.CanBindAIPeerConnector(true, c.connID != "", enabled == 1, zone == c.zone) {
				return fmt.Errorf("invalid bootstrap peer binding for %s", c.peerID)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO principals(principal_id, principal_kind, display_name, connector_id, trust_zone, created_at)
				 VALUES (?, 'ai_peer', ?, ?, ?, ?)`,
				c.peerID, c.display, c.connID, c.zone, now,
			); err != nil {
				return fmt.Errorf("insert ai_peer %s: %w", c.peerID, err)
			}
		}

		// (#49) Enforce canonical workspace root identity for existing project_id in same Tx
		canonRoot := canonicalWorkspacePath(p.RootPath)
		var existingRoot string
		if err := tx.QueryRowContext(ctx, "SELECT root_path FROM projects WHERE id = ?", p.ProjectID).Scan(&existingRoot); err == nil {
			if existingRoot != "" && canonRoot != "" && canonicalWorkspacePath(existingRoot) != canonRoot {
				return fmt.Errorf("project %q is already bound to workspace %q (cannot reopen with %q)", p.ProjectID, existingRoot, canonRoot)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO projects(
			   id, name, root_path, inference_egress, channel_connector_egress,
			   project_daily_budget_micro_usd, max_open_agent_prs, max_agent_prs_per_day, config_sha256, created_at
			 ) VALUES (?, ?, ?, ?, ?, ?, 3, 5, ?, ?)`,
			p.ProjectID, p.ProjectName, canonRoot, p.InferenceEgress, p.ChannelEgress, p.ProjectDailyMicroUSD, cfgHex, now,
		); err != nil {
			return fmt.Errorf("insert project: %w", err)
		}

		var kind string
		if err := tx.QueryRowContext(ctx, "SELECT principal_kind FROM principals WHERE principal_id=?", p.OwnerID).Scan(&kind); err != nil {
			return err
		}
		if !policy.CanAssignProjectRole(true, false, kind == "human") {
			return fmt.Errorf("project owner must be human")
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO project_members(project_id, principal_id, role, joined_at, revoked_at)
			 VALUES (?, ?, 'owner', ?, NULL)`,
			p.ProjectID, p.OwnerID, now,
		); err != nil {
			return err
		}
		// Seed default peer connectors (LeanRein.LoopGuards.bounded_scan_terminates).
		for _, c := range peers {
			role := "reviewer"
			if c.peerID == "agent:local-qwen4" {
				role = "member"
			}
			// Mirror the SQL target-key guard, including on an existing seed.
			var held, other bool
			if err := tx.QueryRowContext(ctx, `SELECT
                EXISTS(SELECT 1 FROM project_members WHERE project_id=? AND principal_id=? AND role='owner'),
                EXISTS(SELECT 1 FROM project_members WHERE project_id=? AND principal_id<>? AND role='owner')`,
				p.ProjectID, c.peerID, p.ProjectID, c.peerID).Scan(&held, &other); err != nil {
				return err
			}
			if !policy.CanMutateProjectOwner(held, role == "owner", true, other) {
				return fmt.Errorf("bootstrap cannot displace the last owner")
			}
			if !policy.CanAssignProjectRole(role == "owner", role == "admin", false) {
				return fmt.Errorf("invalid bootstrap peer role")
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO project_members(project_id, principal_id, role, joined_at, revoked_at)
				 VALUES (?, ?, ?, ?, NULL)`,
				p.ProjectID, c.peerID, role, now,
			); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO agent_profiles(id, version, display_name, system_prompt, memory_scope, voice_avatar_json, allowed_tools_json, created_at)
			 VALUES ('default', 1, 'LeanRein Default', 'Follow Deterministic First, Prose Last.', 'profile_project', '{}', '[]', ?)`,
			now,
		); err != nil {
			return err
		}

		sessID := "sess-" + p.ProjectID
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, parent_session_id, forked_at_event_id, title, created_at, updated_at)
			 VALUES (?, ?, 'shared_channel', ?, 'default', 1, NULL, NULL, 'Main Workspace', ?, ?)`,
			sessID, p.ProjectID, p.OwnerID, now, now,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO space_members(session_id, project_id, principal_id, collab_role, editor_mode, consent_external_ai, joined_at)
			 VALUES (?, ?, ?, 'observer', 'none', 1, ?)`,
			sessID, p.ProjectID, p.OwnerID, now,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO space_members(session_id, project_id, principal_id, collab_role, editor_mode, consent_external_ai, joined_at)
			 VALUES (?, ?, 'agent:local-qwen4', 'lead_editor', 'workspace_worktree', 1, ?)`,
			sessID, p.ProjectID, now,
		); err != nil {
			return err
		}
		if policy.CanAllowExternalSpaceEgress(p.InferenceEgress, p.ChannelEgress) {
			// Seed default project reviewers (LeanRein.LoopGuards.bounded_scan_terminates).
			for _, rev := range []string{"agent:or-grok", "agent:or-gpt", "agent:or-claude", "agent:or-gemini"} {
				if _, err := tx.ExecContext(ctx,
					`INSERT OR IGNORE INTO space_members(session_id, project_id, principal_id, collab_role, editor_mode, consent_external_ai, joined_at)
					 VALUES (?, ?, ?, 'reviewer', 'none', 1, ?)`,
					sessID, p.ProjectID, rev, now,
				); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
