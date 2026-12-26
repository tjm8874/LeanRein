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
	Quarantined    bool                 `json:"quarantined"`
	QuarantineID   string               `json:"quarantine_id,omitempty"`
	EffectiveTaint principal.TaintClass `json:"effective_taint"`
}

// WriteMemoryGoverned resolves authoritative run taint inside the target project in the
// same write Tx, computes `effective = max(dbRunTaint, inputTaint)` (#34), and quarantines
// any write where `effective != 'none'` (LeanRein.ApprovalAcl.memory_write_taint_join_monotone).
func WriteMemoryGoverned(ctx context.Context, st *store.Store, projectID, scopePath, content, runID, taintSummary string, inputTaint principal.TaintClass, manualOwnerWrite bool) (MemoryWriteResult, error) {
	if inputTaint == "" {
		inputTaint = principal.TaintNone
	} else if _, err := principal.ParseTaintClass(string(inputTaint)); err != nil {
		return MemoryWriteResult{}, err
	}
	if strings.TrimSpace(runID) == "" && !manualOwnerWrite {
		return MemoryWriteResult{}, errors.New("run_id required for governed memory write (or set manual_owner_write=true)")
	}

	var res MemoryWriteResult
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		dbTaint := principal.TaintNone
		if strings.TrimSpace(runID) != "" {
			var rawDBTaint string
			if err := tx.QueryRowContext(ctx,
				"SELECT taint_class FROM runs WHERE run_id = ? AND billing_project_id = ?",
				runID, projectID,
			).Scan(&rawDBTaint); err != nil {
				return fmt.Errorf("run %q not found in project %q (fail-closed)", runID, projectID)
			}
			parsed, err := principal.ParseTaintClass(rawDBTaint)
			if err != nil {
				dbTaint = principal.TaintExternal
			} else {
				dbTaint = parsed
			}
		}
		eff := principal.EscalateTaint(dbTaint, inputTaint)
		res.EffectiveTaint = eff
		if eff == principal.TaintNone {
			res.Quarantined = false
			return nil
		}
		qid := fmt.Sprintf("memq-%d", time.Now().UnixNano())
		auditRun := runID
		if auditRun == "" {
			auditRun = "manual-tainted"
		}
		if taintSummary == "" {
			taintSummary = string(eff)
		}
		_, e := tx.ExecContext(ctx,
			`INSERT INTO memory_quarantine(id, scope_path, content, source_run_id_audit, source_event_id, taint_source_summary, created_at, status)
			 VALUES (?, ?, ?, ?, NULL, ?, ?, 'pending')`,
			qid, scopePath, content, auditRun, taintSummary, time.Now().Unix(),
		)
		if e != nil {
			return e
		}
		res.Quarantined = true
		res.QuarantineID = qid
		return nil
	})
	return res, err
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

type MCPToolPinInput struct {
	ToolName        string `json:"tool_name"`
	Description     string `json:"description"`
	SchemaJSON      string `json:"schema_json"`
	SideEffectClass string `json:"side_effect_class,omitempty"`
}

// VerifyOrPinMCPTools enforces rug-pull resistance via `mcp_tool_pins` (#32, #66).
// Canonicalizes schema JSON before SHA-256 hashing; only pins new tools when approveNew is true.
func VerifyOrPinMCPTools(ctx context.Context, st *store.Store, serverID string, tools []MCPToolPinInput, approveNew bool) ([]string, int, error) {
	dropped := []string{}
	pinned := 0
	now := time.Now().Unix()
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		for _, tl := range tools {
			if tl.ToolName == "" {
				continue
			}
			canonSchema := strings.TrimSpace(tl.SchemaJSON)
			var parsed any
			dec := json.NewDecoder(strings.NewReader(canonSchema))
			dec.UseNumber() // large integer limits must not round to the same float64
			if json.Valid([]byte(canonSchema)) && dec.Decode(&parsed) == nil {
				if cb, cErr := json.Marshal(parsed); cErr == nil {
					canonSchema = string(cb)
				}
			}
			sum := sha256.Sum256([]byte(strings.TrimSpace(tl.Description) + "\x00" + canonSchema))
			digest := hex.EncodeToString(sum[:])
			cls := tl.SideEffectClass
			if cls == "" {
				cls = "write_external"
			}
			var existing, existingClass string
			qErr := tx.QueryRowContext(ctx,
				"SELECT descriptor_sha256, side_effect_class FROM mcp_tool_pins WHERE server_id = ? AND tool_name = ?",
				serverID, tl.ToolName,
			).Scan(&existing, &existingClass)
			if qErr == nil {
				if existing != digest || existingClass != cls {
					dropped = append(dropped, serverID+":"+tl.ToolName)
				}
				continue
			}
			if qErr != sql.ErrNoRows {
				return qErr
			}
			if !approveNew {
				dropped = append(dropped, serverID+":"+tl.ToolName)
				continue
			}
			if _, iErr := tx.ExecContext(ctx,
				`INSERT INTO mcp_tool_pins(server_id, tool_name, descriptor_sha256, side_effect_class, approved_at)
				 VALUES (?, ?, ?, ?, ?)`,
				serverID, tl.ToolName, digest, cls, now,
			); iErr != nil {
				return iErr
			}
			pinned++
		}
		return nil
	})
	return dropped, pinned, err
}
