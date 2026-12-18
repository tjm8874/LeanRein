// Package session implements point-in-time session DAG forking, cross-space
// frozen snapshot sharing, irreversible GDPR tombstone scrubbing (LeanRein.SessionRun),
// Japanese trigram FTS5 search, owner-pinned AGENTS.md verification, and fixed
// 7-slot Prefix-Cache assembly (§2, §6.2, §11.2).
package session

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

type EventRecord struct {
	EventID     int64  `json:"event_id"`
	SessionID   string `json:"session_id"`
	RunID       string `json:"run_id,omitempty"`
	TurnSeq     int    `json:"turn_seq"`
	Kind        string `json:"kind"`
	TextContent string `json:"text_content"`
	Trust       string `json:"trust"`
	CreatedAt   int64  `json:"created_at"`
}

func AppendEvent(ctx context.Context, st *store.Store, project, sessionID, runID, kind, text, trust string, turnSeq int) (int64, string, error) {
	if kind == "" {
		kind = "user_msg"
	}
	// (#38, #60) Authoritative event taint_class: only owner-authored user_msg/system_notice may be clean
	if trust == "" || (kind != "user_msg" && kind != "system_notice" && kind != "assistant_msg") {
		trust = "untrusted"
	}
	evTaint := "external"
	switch trust {
	case "owner":
		evTaint = "none"
	case "principal":
		evTaint = "repo_pinned"
	default:
		trust = "untrusted"
		evTaint = "external"
	}
	var evID int64
	var spillPath, artifactID string
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var owner string
		if err := tx.QueryRowContext(ctx, `SELECT project_id FROM sessions WHERE id=? AND project_id=? AND
            (?='' OR EXISTS(SELECT 1 FROM runs WHERE run_id=? AND session_id=sessions.id AND billing_project_id=sessions.project_id))`, sessionID, project, runID, runID).Scan(&owner); err != nil {
			return err
		}
		part := map[string]string{"kind": "text", "trust": trust}
		if kind == "tool_result" && len(text) > policy.MaxInlineOverflowBytes {
			var err error
			text, artifactID, spillPath, err = spillToolResult(ctx, tx, st, owner, runID, text)
			part["artifact_id"] = artifactID
			if err != nil {
				return err
			}
		}
		part["fallback_text"] = text
		parts, _ := json.Marshal([]map[string]string{part})
		res, e := tx.ExecContext(ctx,
			`INSERT INTO events(session_id, run_id, origin_event_id, turn_seq, kind, endpoint_id, parts_json, text_content, taint_class, created_at)
			 VALUES (?, NULLIF(?,''), NULL, ?, ?, NULL, ?, ?, ?, ?)`,
			sessionID, runID, turnSeq, kind, string(parts), text, evTaint, time.Now().Unix(),
		)
		if e != nil {
			return e
		}
		evID, e = res.LastInsertId()
		return e
	})
	if err != nil && spillPath != "" {
		_ = os.Remove(spillPath)
	}
	return evID, artifactID, err
}

// (#86) Encode session IDs via SQLite hex() in visited path so commas/delimiters in IDs never false-positive as cycles.
const sessionAncestryCTE = `WITH RECURSIVE anc(id, project_id, max_ev, path) AS (
	SELECT id, project_id, 9223372036854775807, ',' || hex(CAST(id AS BLOB)) || ',' FROM sessions WHERE id = ?
	UNION ALL
	SELECT p.id, p.project_id,
	       CASE WHEN anc.max_ev < s.forked_at_event_id THEN anc.max_ev ELSE s.forked_at_event_id END,
	       anc.path || hex(CAST(p.id AS BLOB)) || ','
	  FROM anc
	  JOIN sessions s ON s.id = anc.id
	  JOIN sessions p ON p.id = s.parent_session_id AND p.project_id = anc.project_id
	 WHERE s.parent_session_id IS NOT NULL AND s.forked_at_event_id IS NOT NULL
	   AND INSTR(anc.path, ',' || hex(CAST(p.id AS BLOB)) || ',') = 0
)`

// MaxVisibleSessionTaint returns the maximum taint_class across all visible events in a session
// (unbounded acyclic multi-level fork ancestry within the same project; fails closed on DB error) (#38, #69, #79).
func MaxVisibleSessionTaint(ctx context.Context, st *store.Store, sessionID string) string {
	var maxRank int
	if err := st.DB().QueryRowContext(ctx,
		sessionAncestryCTE+`
		SELECT COALESCE(MAX(CASE e.taint_class WHEN 'external' THEN 2 WHEN 'repo_pinned' THEN 1 ELSE 0 END), 0)
		  FROM events e JOIN anc ON e.session_id = anc.id WHERE e.event_id <= anc.max_ev`,
		sessionID,
	).Scan(&maxRank); err != nil {
		return "external"
	}
	if maxRank >= 2 {
		return "external"
	}
	if maxRank == 1 {
		return "repo_pinned"
	}
	return "none"
}

// ForkSession creates a child session pinned at `forkedAtEventID`.
// Parent events with `event_id > forkedAtEventID` are never visible in the child
// (`LeanRein.SessionRun.fork_point_in_time_isolated`).
func ForkSession(ctx context.Context, st *store.Store, parentSessionID, childSessionID, title string, forkedAtEventID int64) error {
	now := time.Now().Unix()
	return st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var projID, spaceKind, ownerID, profID string
		var profVer int
		err := tx.QueryRowContext(ctx,
			`SELECT project_id, space_kind, owner_principal_id, profile_id, profile_version
			   FROM sessions WHERE id = ?`,
			parentSessionID,
		).Scan(&projID, &spaceKind, &ownerID, &profID, &profVer)
		if err != nil {
			return fmt.Errorf("parent session %s not found: %w", parentSessionID, err)
		}
		var exists int
		if err := tx.QueryRowContext(ctx,
			sessionAncestryCTE+` SELECT COUNT(*) FROM events e JOIN anc ON e.session_id = anc.id WHERE e.event_id = ? AND e.event_id <= anc.max_ev`,
			parentSessionID, forkedAtEventID,
		).Scan(&exists); err != nil || exists == 0 {
			return fmt.Errorf("fork event %d is not visible in parent session %s", forkedAtEventID, parentSessionID)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, parent_session_id, forked_at_event_id, title, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			childSessionID, projID, spaceKind, ownerID, profID, profVer, parentSessionID, forkedAtEventID, title, now, now,
		)
		return err
	})
}

// VisibleEvents returns point-in-time isolated multi-level ancestry events (`event_id <= min(forked_at_event_id)`)
// followed by the session's own events (`> afterEventID`) (#69).
func VisibleEvents(ctx context.Context, st *store.Store, sessionID string, afterEventID int64) ([]EventRecord, error) {
	var exists int
	if err := st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE id = ?", sessionID).Scan(&exists); err != nil || exists == 0 {
		return nil, fmt.Errorf("session %s not found", sessionID)
	}
	rows, err := st.DB().QueryContext(ctx,
		sessionAncestryCTE+`
		SELECT e.event_id, e.session_id, COALESCE(e.run_id,''), e.turn_seq, e.kind, e.text_content, e.created_at
		  FROM events e JOIN anc ON e.session_id = anc.id
		 WHERE e.event_id <= anc.max_ev AND e.event_id > ?
		 ORDER BY e.event_id ASC`,
		sessionID, afterEventID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EventRecord
	for rows.Next() {
		var r EventRecord
		if err := rows.Scan(&r.EventID, &r.SessionID, &r.RunID, &r.TurnSeq, &r.Kind, &r.TextContent, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type ShareItem struct {
	ItemID            int64  `json:"item_id"`
	ShareID           string `json:"share_id"`
	ProjectID         string `json:"project_id"`
	SourceEventID     int64  `json:"source_event_id"`
	ExcerptText       string `json:"excerpt_text"`
	ScrubbedTombstone int    `json:"scrubbed_tombstone"`
}

// CreateFrozenShare creates a cross-space frozen snapshot within the same project
// enforced by composite FKs and `topic_share_item_bounds_ins` (`LeanRein.SessionRun.share_same_project_and_frozen`).
func CreateFrozenShare(ctx context.Context, st *store.Store, shareID, projectID, srcSession, dstSession, sharedBy string, frozenMaxEventID int64, eventIDs []int64) error {
	now := time.Now().Unix()
	return st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var srcProj, dstProj string
		if err := tx.QueryRowContext(ctx, "SELECT project_id FROM sessions WHERE id = ?", srcSession).Scan(&srcProj); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT project_id FROM sessions WHERE id = ?", dstSession).Scan(&dstProj); err != nil {
			return err
		}
		if !policy.CanShareAcrossProjects(srcProj, dstProj) || !policy.CanShareAcrossProjects(srcProj, projectID) {
			return fmt.Errorf("cross-project share forbidden (%s -> %s)", srcProj, dstProj)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO topic_shares(share_id, project_id, source_session_id, source_topic_id, target_session_id, shared_by, share_mode, frozen_max_event_id, created_at)
			 VALUES (?, ?, ?, NULL, ?, ?, 'snapshot_frozen', ?, ?)`,
			shareID, projectID, srcSession, dstSession, sharedBy, frozenMaxEventID, now,
		); err != nil {
			return err
		}
		for _, eid := range eventIDs {
			var txt, owner, eventProject string
			err := tx.QueryRowContext(ctx,
				`SELECT e.text_content, e.session_id, s.project_id FROM events e
				 JOIN sessions s ON s.id = e.session_id WHERE e.event_id = ?`, eid,
			).Scan(&txt, &owner, &eventProject)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if !policy.ValidSnapshotEvent(err == nil, eventProject == projectID && dstProj == projectID,
				owner == srcSession, policy.IsEventVisibleInFork(int(eid), int(frozenMaxEventID))) {
				return fmt.Errorf("share event %d missing, outside source session or beyond frozen_max_event_id %d", eid, frozenMaxEventID)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO topic_share_items(share_id, project_id, source_event_id, excerpt_text, artifact_id, scrubbed_tombstone)
				 VALUES (?, ?, ?, ?, NULL, 0)`,
				shareID, projectID, eid, txt,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func ListShareItems(ctx context.Context, st *store.Store, shareID string) ([]ShareItem, error) {
	rows, err := st.DB().QueryContext(ctx,
		`SELECT item_id, share_id, project_id, source_event_id, excerpt_text, scrubbed_tombstone
		   FROM topic_share_items WHERE share_id = ? ORDER BY item_id ASC`, shareID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []ShareItem
	for rows.Next() {
		var it ShareItem
		if err := rows.Scan(&it.ItemID, &it.ShareID, &it.ProjectID, &it.SourceEventID, &it.ExcerptText, &it.ScrubbedTombstone); err != nil {
			return nil, err
		}
		if !policy.CanRestoreTombstone(it.ScrubbedTombstone == 1) {
			it.ExcerptText = "[deleted_by_author]"
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// DeleteEventWithTombstone deletes the source event; SQLite trigger `events_ad_scrub_shares`
// irreversibly scrubs all shared excerpts to `[deleted_by_author]` (`scrubbed_tombstone = 1`).
func DeleteEventWithTombstone(ctx context.Context, st *store.Store, eventID int64) error {
	return st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM events WHERE event_id = ?", eventID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return errors.New("event not found")
		}
		return nil
	})
}

func SearchEventsTrigram(ctx context.Context, st *store.Store, projectID, query string, limit int) ([]EventRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := st.DB().QueryContext(ctx,
		`SELECT e.event_id, e.session_id, COALESCE(e.run_id,''), e.turn_seq, e.kind, e.text_content, e.created_at
		   FROM events_fts f
		   JOIN events e ON e.event_id = f.rowid
		   JOIN sessions s ON s.id = e.session_id
		  WHERE s.project_id = ? AND events_fts MATCH ?
		  ORDER BY e.event_id DESC LIMIT ?`,
		projectID, query, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRecord
	for rows.Next() {
		var r EventRecord
		if err := rows.Scan(&r.EventID, &r.SessionID, &r.RunID, &r.TurnSeq, &r.Kind, &r.TextContent, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type InstructionFileStatus struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Trust      string `json:"trust"`       // "principal" | "untrusted"
	TaintClass string `json:"taint_class"` // "repo_pinned" | "external"
}

// InspectInstructionFiles checks workspace `AGENTS.md` against `.leanrein/trusted_instructions.json` (§11.2).
func InspectInstructionFiles(workspaceRoot string) []InstructionFileStatus {
	if workspaceRoot == "" {
		return []InstructionFileStatus{}
	}
	pins := map[string]string{}
	if rawPin, err := os.ReadFile(filepath.Join(workspaceRoot, ".leanrein", "trusted_instructions.json")); err == nil {
		_ = json.Unmarshal(rawPin, &pins)
	}
	var out []InstructionFileStatus
	for _, rel := range []string{"AGENTS.md", "CLAUDE.md"} {
		raw, err := os.ReadFile(filepath.Join(workspaceRoot, rel))
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		sha := hex.EncodeToString(sum[:])
		st := InstructionFileStatus{
			Path:       rel,
			SHA256:     sha,
			Trust:      "untrusted",
			TaintClass: "external",
		}
		if pinned, ok := pins[rel]; ok && pinned == sha {
			st.Trust = "principal"
			st.TaintClass = "repo_pinned"
		}
		out = append(out, st)
	}
	if out == nil {
		return []InstructionFileStatus{}
	}
	return out
}

type PrefixSlots struct {
	System            string
	ToolsJSON         string
	AgentProfile      string
	AgentsMD          string
	Memory            string
	CompactionSummary string
	RecentHistory     string
}

type SlotMetric struct {
	Order        int    `json:"order"`
	Name         string `json:"name"`
	Bytes        int    `json:"bytes"`
	ApproxTokens int    `json:"approx_tokens"`
}

// AssemblePromptPrefix enforces the frozen 7-slot Prefix-Cache order (§11.2).
func AssemblePromptPrefix(p PrefixSlots) ([]SlotMetric, int) {
	ordered := []struct {
		name string
		body string
	}{
		{"1_system", p.System},
		{"2_tools", p.ToolsJSON},
		{"3_agent_profile", p.AgentProfile},
		{"4_agents_md", p.AgentsMD},
		{"5_memory", p.Memory},
		{"6_compaction_summary", p.CompactionSummary},
		{"7_recent_history", p.RecentHistory},
	}
	metrics := make([]SlotMetric, 0, len(ordered))
	totalTok := 0
	for i, s := range ordered {
		tok := (len(s.body) + 3) / 4
		totalTok += tok
		metrics = append(metrics, SlotMetric{
			Order:        i + 1,
			Name:         s.name,
			Bytes:        len(s.body),
			ApproxTokens: tok,
		})
	}
	return metrics, totalTok
}

// The event and its index commit together. A failed append never falls back to inline plaintext.
func spillToolResult(ctx context.Context, tx *sql.Tx, st *store.Store, project, runID, payload string) (string, string, string, error) {
	sha := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	dir := filepath.Join(st.ArtifactBase(), "overflow")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", "", err
	}
	f, err := os.CreateTemp(dir, "art-ovf-*")
	if err != nil {
		return "", "", "", err
	}
	path := f.Name()
	id := filepath.Base(path)
	_, err = f.WriteString(payload)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", "", path, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO artifacts(artifact_id,project_id,origin_run_id,kind,filename,mime_type,byte_size,sha256,storage_rel_path,upload_state,created_at)
        VALUES (?,?,?,'tool_overflow','tool_result.overflow.txt','text/plain',?,?,?,'ready',?)`, id, project, runID, len(payload), sha, "overflow/"+id, time.Now().Unix())
	half := policy.MaxInlineOverflowBytes / 4
	left, right := half, len(payload)-half
	for left > half-utf8.UTFMax+1 && !utf8.RuneStart(payload[left]) {
		left--
	}
	for right < len(payload)-half+utf8.UTFMax-1 && !utf8.RuneStart(payload[right]) {
		right++
	}
	digest := fmt.Sprintf("%s\n... [spilled %d bytes to artifact %s sha256=%s] ...\n%s", payload[:left], len(payload), id, sha[:12], payload[right:])
	return digest, id, path, err
}

type CompactionResult struct {
	SessionID        string   `json:"session_id"`
	EventCount       int      `json:"event_count"`
	ActiveTaintClass string   `json:"active_taint_class"`
	PendingApprovals []string `json:"pending_approvals"`
	LatestTreeSHA    string   `json:"latest_tree_sha"`
	Summary          string   `json:"summary"`
}

// CompactSessionWithDBFacts generates a deterministic compaction summary re-injecting
// authoritative SQLite facts (pending approvals, active taint, latest snapshot tree_sha) (#29).
func CompactSessionWithDBFacts(ctx context.Context, st *store.Store, projectID, sessionID string) (CompactionResult, error) {
	evs, err := VisibleEvents(ctx, st, sessionID, 0)
	if err != nil {
		return CompactionResult{}, err
	}
	taint := MaxVisibleSessionTaint(ctx, st, sessionID)
	pending := []string{}
	rows, qErr := st.DB().QueryContext(ctx,
		`SELECT a.approval_id FROM approvals a JOIN runs r ON a.run_id = r.run_id
		  WHERE r.session_id = ? AND a.status = 'pending' ORDER BY a.idle_expires_at ASC, a.approval_id ASC LIMIT ?`, sessionID, policy.MaxCompactionPending,
	)
	if qErr != nil {
		return CompactionResult{}, fmt.Errorf("compact pending approvals query: %w", qErr)
	}
	defer rows.Close()
	for rows.Next() {
		var aid string
		if scanErr := rows.Scan(&aid); scanErr != nil {
			return CompactionResult{}, scanErr
		}
		pending = append(pending, aid)
	}
	if err := rows.Err(); err != nil {
		return CompactionResult{}, err
	}
	var latestTree string
	_ = st.DB().QueryRowContext(ctx,
		`SELECT s.tree_sha FROM step_snapshots s JOIN runs r ON s.run_id = r.run_id
		  WHERE r.session_id = ? ORDER BY s.created_at DESC LIMIT 1`, sessionID,
	).Scan(&latestTree)
	summary := fmt.Sprintf("[COMPACTION] events=%d taint=%s pending_approvals=%d latest_tree_sha=%s",
		len(evs), taint, len(pending), latestTree)
	return CompactionResult{
		SessionID:        sessionID,
		EventCount:       len(evs),
		ActiveTaintClass: taint,
		PendingApprovals: pending,
		LatestTreeSHA:    latestTree,
		Summary:          summary,
	}, nil
}
