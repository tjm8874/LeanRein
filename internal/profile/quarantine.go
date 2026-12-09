// Package profile implements tainted memory quarantine (`memory_quarantine`),
// static prompt-injection quarantine for external skills (`skill_quarantine`),
// and MIOU startup binary SHA-256 verification for `stdio` MCP servers (§5.2, §11.4, §11.9).
package profile

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/principal"
	"github.com/tjm8874/LeanRein/internal/store"
)

var ErrMCPBinaryHashDrift = errors.New("MIOU quarantine: stdio MCP binary SHA-256 drifted from pinned artifact_sha256")

type MemoryWriteResult struct {
	Quarantined  bool   `json:"quarantined"`
	QuarantineID string `json:"quarantine_id,omitempty"`
}

// WriteMemoryGoverned intercepts persistent memory mutations during tainted runs
// (`taint_class != 'none'`) and diverts them into `memory_quarantine` (§11.4).
func WriteMemoryGoverned(ctx context.Context, st *store.Store, scopePath, content, runID, taintSummary string, taint principal.TaintClass) (MemoryWriteResult, error) {
	if taint == "" || taint == principal.TaintNone {
		return MemoryWriteResult{Quarantined: false}, nil
	}
	qid := fmt.Sprintf("memq-%d", time.Now().UnixNano())
	if runID == "" {
		runID = "tainted-run"
	}
	if taintSummary == "" {
		taintSummary = string(taint)
	}
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO memory_quarantine(id, scope_path, content, source_run_id_audit, source_event_id, taint_source_summary, created_at, status)
			 VALUES (?, ?, ?, ?, NULL, ?, ?, 'pending')`,
			qid, scopePath, content, runID, taintSummary, time.Now().Unix(),
		)
		return e
	})
	return MemoryWriteResult{Quarantined: true, QuarantineID: qid}, err
}

var suspiciousSkillPatterns = []struct {
	code   string
	needle string
}{
	{"PROMPT_INJECTION_IGNORE", "ignore previous instructions"},
	{"PROMPT_INJECTION_SYSTEM_OVERRIDE", "disregard all safety"},
	{"SHELL_PIPE_EXEC", "| sh"},
	{"SHELL_PIPE_BASH", "| bash"},
	{"SHELL_PIPE_ZSH", "| zsh"},
	{"SECRET_EXFIL_ENV", "cat ~/.ssh"},
	{"SECRET_EXFIL_KEYCHAIN", "security find-generic-password -w"},
	{"BIDI_TROJAN_SOURCE", "\u202e"},
}

// ScanAndQuarantineSkill performs deterministic static inspection on an external SKILL.md
// payload and registers it in `skill_quarantine(status='pending')` (§11.9).
func ScanAndQuarantineSkill(ctx context.Context, st *store.Store, skillID, sourceURI, skillBody string) ([]string, error) {
	sum := sha256.Sum256([]byte(skillBody))
	treeSHA := hex.EncodeToString(sum[:])
	lower := strings.ToLower(skillBody)

	var findings []string
	for _, p := range suspiciousSkillPatterns {
		if strings.Contains(lower, strings.ToLower(p.needle)) || strings.Contains(skillBody, p.needle) {
			findings = append(findings, p.code)
		}
	}
	findingsJSON, _ := json.Marshal(findings)
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO skill_quarantine(skill_id, source_uri, tree_sha256, static_scan_findings, status, reviewed_by, created_at)
			 VALUES (?, ?, ?, ?, 'pending', NULL, ?)`,
			skillID, sourceURI, treeSHA, string(findingsJSON), time.Now().Unix(),
		)
		return e
	})
	return findings, err
}

// PinStdioMCPServer pins a stdio MCP binary's SHA-256 in `mcp_servers` (SQLite enforces
// `CHECK (transport != 'stdio' OR artifact_sha256 IS NOT NULL)`).
func PinStdioMCPServer(ctx context.Context, st *store.Store, serverID, binaryPath, approvedBy string, args []string) (string, error) {
	raw, err := os.ReadFile(binaryPath)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])
	cmdJSON, _ := json.Marshal(append([]string{binaryPath}, args...))

	err = st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO mcp_servers(server_id, transport, launch_cmd_json, source_kind, source_ref, artifact_sha256, approved_by, status, approved_at)
			 VALUES (?, 'stdio', ?, 'owner_built', ?, ?, ?, 'enabled', ?)`,
			serverID, string(cmdJSON), binaryPath, shaHex, approvedBy, time.Now().Unix(),
		)
		return e
	})
	return shaHex, err
}

// VerifyStdioMCPBeforeLaunch re-hashes the executable on every spawn to defeat MIOU
// (Modify-In-Place / On-Update) supply-chain trojans (§11.9).
func VerifyStdioMCPBeforeLaunch(ctx context.Context, st *store.Store, serverID, binaryPath string) error {
	var pinnedSHA, status string
	err := st.DB().QueryRowContext(ctx,
		"SELECT COALESCE(artifact_sha256,''), status FROM mcp_servers WHERE server_id = ?", serverID,
	).Scan(&pinnedSHA, &status)
	if err != nil {
		return fmt.Errorf("mcp_server %s not registered: %w", serverID, err)
	}
	if status != "enabled" {
		return fmt.Errorf("mcp_server %s is %s (not enabled)", serverID, status)
	}
	raw, err := os.ReadFile(binaryPath)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	actualSHA := hex.EncodeToString(sum[:])
	if actualSHA != pinnedSHA {
		_ = st.WithWriteTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx, "UPDATE mcp_servers SET status = 'quarantined' WHERE server_id = ?", serverID)
			return e
		})
		return fmt.Errorf("%w: pinned=%s actual=%s", ErrMCPBinaryHashDrift, pinnedSHA, actualSHA)
	}
	return nil
}
