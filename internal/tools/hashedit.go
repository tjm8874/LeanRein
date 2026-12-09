// Package tools implements Lean-verified Hash-Anchored Edits (`LINE#HASH`,
// LeanRein.HashEdit.atomic_preserve_on_mismatch) and domain-verified Egress auditing.
package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tjm8874/LeanRein/internal/principal"
)

var (
	ErrHashMismatch    = errors.New("LINE#HASH anchor mismatch: original buffer preserved untouched")
	ErrForbiddenTarget = errors.New("target path blocked by LeanRein workspace secret-path exclusion")
)

type EditHunk struct {
	StartLine    int    `json:"start_line"`         // 1-based inclusive
	EndLine      int    `json:"end_line,omitempty"` // 1-based inclusive (defaults to StartLine)
	ExpectedHash string `json:"expected_hash"`      // 4-hex-char SHA-256 line anchor of StartLine
	EndHash      string `json:"end_hash,omitempty"` // optional 4-hex-char SHA-256 anchor of EndLine
	Replacement  string `json:"replacement"`        // replacement line(s); UseDelete=true to remove lines
	DeleteLines  bool   `json:"delete_lines,omitempty"`
}

// LineHash returns the canonical 4-hex-char SHA-256 anchor for a single line (without trailing \n or \r).
func LineHash(line string) string {
	trimmed := strings.TrimSuffix(line, "\r")
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:2])
}

func splitLinesPreserve(src string) ([]string, bool) {
	if src == "" {
		return nil, false
	}
	trailingNL := strings.HasSuffix(src, "\n")
	trimmed := strings.TrimSuffix(src, "\n")
	return strings.Split(trimmed, "\n"), trailingNL
}

// FormatAnchored renders 1-based `LINE#HASH: content` lines for LLM/API inspection.
func FormatAnchored(src string) string {
	lines, _ := splitLinesPreserve(src)
	var b strings.Builder
	for i, ln := range lines {
		fmt.Fprintf(&b, "%d#%s: %s\n", i+1, LineHash(ln), strings.TrimSuffix(ln, "\r"))
	}
	return b.String()
}

// ApplyHashEdit pre-validates every hunk's bounds, non-overlap, and `LINE#HASH` digest
// in memory before mutating a single line. On ANY mismatch, it returns `src` completely
// unchanged (1-to-1 Go realization of `LeanRein.HashEdit.atomic_preserve_on_mismatch`).
func ApplyHashEdit(src string, hunks []EditHunk) (string, error) {
	if len(hunks) == 0 {
		return src, nil
	}
	lines, trailingNL := splitLinesPreserve(src)
	norm := make([]EditHunk, len(hunks))
	for i, h := range hunks {
		if h.EndLine == 0 {
			h.EndLine = h.StartLine
		}
		if h.StartLine < 1 || h.EndLine < h.StartLine || h.EndLine > len(lines) {
			return src, fmt.Errorf("%w: line range %d..%d out of bounds (total=%d)",
				ErrHashMismatch, h.StartLine, h.EndLine, len(lines))
		}
		actualStart := LineHash(lines[h.StartLine-1])
		if !strings.EqualFold(strings.TrimSpace(h.ExpectedHash), actualStart) {
			return src, fmt.Errorf("%w: line %d expected #%s, got #%s",
				ErrHashMismatch, h.StartLine, h.ExpectedHash, actualStart)
		}
		if h.EndHash != "" {
			actualEnd := LineHash(lines[h.EndLine-1])
			if !strings.EqualFold(strings.TrimSpace(h.EndHash), actualEnd) {
				return src, fmt.Errorf("%w: end line %d expected #%s, got #%s",
					ErrHashMismatch, h.EndLine, h.EndHash, actualEnd)
			}
		}
		norm[i] = h
	}

	sort.Slice(norm, func(i, j int) bool {
		return norm[i].StartLine < norm[j].StartLine
	})
	for i := 1; i < len(norm); i++ {
		if norm[i].StartLine <= norm[i-1].EndLine {
			return src, fmt.Errorf("%w: overlapping hunks %d..%d and %d..%d",
				ErrHashMismatch, norm[i-1].StartLine, norm[i-1].EndLine, norm[i].StartLine, norm[i].EndLine)
		}
	}

	// All anchors verified — apply bottom-up on a fresh slice copy.
	out := append([]string(nil), lines...)
	for i := len(norm) - 1; i >= 0; i-- {
		h := norm[i]
		var repl []string
		if !h.DeleteLines {
			clean := strings.TrimSuffix(h.Replacement, "\n")
			repl = strings.Split(clean, "\n")
		}
		prefix := out[:h.StartLine-1]
		suffix := append([]string(nil), out[h.EndLine:]...)
		out = append(append(prefix, repl...), suffix...)
	}
	if len(out) == 0 {
		return "", nil
	}
	joined := strings.Join(out, "\n")
	if trailingNL {
		joined += "\n"
	}
	return joined, nil
}

// ApplyHashEditFile atomically edits a workspace-relative file after enforcing secret-path exclusion.
func ApplyHashEditFile(workspaceRoot, relPath string, hunks []EditHunk) (string, error) {
	if principal.IsForbiddenSecretPath(relPath) {
		return "", fmt.Errorf("%w: %s", ErrForbiddenTarget, relPath)
	}
	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absRoot, filepath.Clean(relPath))
	if !strings.HasPrefix(target, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: path escapes workspace", ErrForbiddenTarget)
	}
	origBytes, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	updated, err := ApplyHashEdit(string(origBytes), hunks)
	if err != nil {
		return string(origBytes), err
	}
	tmp := target + ".leanrein.tmp"
	if err := os.WriteFile(tmp, []byte(updated), 0o644); err != nil {
		return string(origBytes), err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return string(origBytes), err
	}
	return updated, nil
}

// IsDomainAllowed checks leading-dot suffix and exact-host matching per `egress_proxy.allowed_domains` (§5.1).
func IsDomainAllowed(hostOrAddr, allowedCSV string) bool {
	host := strings.TrimSpace(hostOrAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, raw := range strings.Split(allowedCSV, ",") {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, ".") {
			base := strings.TrimPrefix(pat, ".")
			if host == base || strings.HasSuffix(host, pat) {
				return true
			}
		} else if host == pat {
			return true
		}
	}
	return false
}

type DeniedDomainEvent struct {
	Host       string `json:"host"`
	Reason     string `json:"reason"`
	ObservedAt int64  `json:"observed_at"`
}

type EgressAuditRing struct {
	mu     sync.Mutex
	events []DeniedDomainEvent
	cap    int
}

func NewEgressAuditRing(capacity int) *EgressAuditRing {
	if capacity <= 0 {
		capacity = 32
	}
	return &EgressAuditRing{cap: capacity}
}

func (r *EgressAuditRing) RecordDenied(host, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := DeniedDomainEvent{Host: host, Reason: reason, ObservedAt: time.Now().Unix()}
	if len(r.events) >= r.cap {
		r.events = append(r.events[1:], ev)
	} else {
		r.events = append(r.events, ev)
	}
}

func (r *EgressAuditRing) Recent() []DeniedDomainEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]DeniedDomainEvent, len(r.events))
	copy(out, r.events)
	return out
}
