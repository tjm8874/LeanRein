// Package tools implements Lean-verified Hash-Anchored Edits (`LINE#HASH`,
// LeanRein.HashEdit.atomic_preserve_on_mismatch) and domain-verified Egress auditing.
package tools

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	ErrConcurrentEdit  = errors.New("concurrent file modification detected before commit: older edit rejected")

	hashEditCommitMu sync.Mutex
)

type EditHunk struct {
	StartLine    int    `json:"start_line"`         // 1-based inclusive
	EndLine      int    `json:"end_line,omitempty"` // 1-based inclusive (defaults to StartLine)
	ExpectedHash string `json:"expected_hash"`      // 4-hex-char SHA-256 line anchor of StartLine
	EndHash      string `json:"end_hash,omitempty"` // optional 4-hex-char SHA-256 anchor of EndLine
	Replacement  string `json:"replacement"`        // replacement line(s); DeleteLines=true to remove lines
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

func isProtectedEditRelPath(rel string) bool {
	if strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') {
		return true
	}
	if principal.IsForbiddenSecretPath(rel) || IsSecretWorktreeFile(rel) {
		return true
	}
	slashed := strings.ToLower(filepath.ToSlash(filepath.Clean(rel)))
	if slashed == ".git" || strings.HasPrefix(slashed, ".git/") ||
		slashed == ".leanrein" || strings.HasPrefix(slashed, ".leanrein/") {
		return true
	}
	return false
}

func readAllViaRoot(root *os.Root, rel string) ([]byte, os.FileMode, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: target %s is not a regular file", ErrForbiddenTarget, rel)
	}
	raw, err := io.ReadAll(f)
	return raw, fi.Mode().Perm(), err
}

// ApplyHashEditFile atomically edits a workspace-confined file (#8).
func ApplyHashEditFile(workspaceRoot, relPath string, hunks []EditHunk) (string, error) {
	return ApplyHashEditFileCAS(workspaceRoot, relPath, "", hunks, nil)
}

// ApplyHashEditFileCAS confines all file operations to `os.OpenRoot(workspaceRoot)`,
// re-checks protected/secret targets AFTER symlink resolution, writes via an exclusive
// `O_CREAT|O_EXCL` random temp file inside the root, and verifies compare-and-swap
// content SHA-256 before rename so concurrent writers never overwrite newer revisions (#8).
func ApplyHashEditFileCAS(
	workspaceRoot, relPath, expectedFileSHA256 string,
	hunks []EditHunk,
	beforeCommitHook func(),
) (string, error) {
	if relPath == "" || filepath.IsAbs(relPath) || isProtectedEditRelPath(relPath) {
		return "", fmt.Errorf("%w: %s", ErrForbiddenTarget, relPath)
	}
	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return "", err
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}
	cleanRel := filepath.Clean(relPath)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: path escapes workspace", ErrForbiddenTarget)
	}

	root, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return "", err
	}
	defer root.Close()

	// Kernel/stdlib root-confined Stat blocks any symlink escaping `resolvedRoot`!
	if _, err := root.Stat(cleanRel); err != nil {
		if os.IsNotExist(err) {
			return "", err
		}
		return "", fmt.Errorf("%w: %v", ErrForbiddenTarget, err)
	}

	// Resolve intra-workspace symlinks and re-apply secret/protected path exclusions (#8)!
	resolvedTargetAbs, err := filepath.EvalSymlinks(filepath.Join(resolvedRoot, cleanRel))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrForbiddenTarget, err)
	}
	resolvedRel, err := filepath.Rel(resolvedRoot, resolvedTargetAbs)
	if err != nil || resolvedRel == "." || resolvedRel == ".." || strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: symlink escapes workspace root", ErrForbiddenTarget)
	}
	if isProtectedEditRelPath(resolvedRel) {
		return "", fmt.Errorf("%w: resolved target %s is protected", ErrForbiddenTarget, resolvedRel)
	}

	// Phase 1: Read initial revision via os.Root and pre-validate hunks
	origBytes, perm, err := readAllViaRoot(root, resolvedRel)
	if err != nil {
		return "", err
	}
	origSum := sha256.Sum256(origBytes)
	origHex := hex.EncodeToString(origSum[:])
	if expectedFileSHA256 != "" && !strings.EqualFold(strings.TrimSpace(expectedFileSHA256), origHex) {
		return string(origBytes), fmt.Errorf("%w: expected sha256 %s, got %s", ErrConcurrentEdit, expectedFileSHA256, origHex)
	}
	updated, err := ApplyHashEdit(string(origBytes), hunks)
	if err != nil {
		return string(origBytes), err
	}

	if beforeCommitHook != nil {
		beforeCommitHook()
	}

	// Phase 2: Serialized CAS check (in-process mutex + cross-process flock #47-7) + atomic rename
	hashEditCommitMu.Lock()
	defer hashEditCommitMu.Unlock()

	if lf, lErr := root.Open(resolvedRel); lErr == nil {
		unlock := lockFileExclusive(lf)
		defer func() {
			unlock()
			_ = lf.Close()
		}()
	}

	curBytes, curPerm, err := readAllViaRoot(root, resolvedRel)
	if err != nil {
		return string(origBytes), err
	}
	curSum := sha256.Sum256(curBytes)
	if curSum != origSum {
		return string(curBytes), fmt.Errorf("%w: base revision changed concurrently", ErrConcurrentEdit)
	}
	if perm == 0 {
		perm = curPerm
	}
	if perm == 0 {
		perm = 0o644
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpRel := fmt.Sprintf("%s.lr-%s.tmp", resolvedRel, hex.EncodeToString(rnd[:]))
	tf, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return string(curBytes), err
	}
	if _, err := tf.Write([]byte(updated)); err != nil {
		_ = tf.Close()
		_ = root.Remove(tmpRel)
		return string(curBytes), err
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		_ = root.Remove(tmpRel)
		return string(curBytes), err
	}
	if err := tf.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return string(curBytes), err
	}
	if err := root.Rename(tmpRel, resolvedRel); err != nil {
		_ = root.Remove(tmpRel)
		return string(curBytes), err
	}
	return updated, nil
}

// ReadFileConfined reads a workspace-relative regular file strictly inside `os.OpenRoot`,
// rejecting any symlink component (including internal symlinks to `.env`), forbidden secret
// paths, and non-regular files (FIFOs/devices), bounded to `maxBytes` (#41, #31).
func ReadFileConfined(workspaceRoot, relPath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 128 << 10
	}
	clean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(relPath)))
	if clean == "" || clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\x00") {
		return nil, fmt.Errorf("%w: invalid workspace-relative path %q", ErrForbiddenTarget, relPath)
	}
	if principal.IsForbiddenSecretPath(clean) {
		return nil, fmt.Errorf("%w: forbidden secret path %q", ErrForbiddenTarget, relPath)
	}
	root, err := os.OpenRoot(workspaceRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	// Walk every path component with Lstat inside os.Root; reject ANY symlink (#41)
	segs := strings.Split(clean, "/")
	cur := ""
	for _, seg := range segs {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if principal.IsForbiddenSecretPath(cur) {
			return nil, fmt.Errorf("%w: forbidden secret component %q", ErrForbiddenTarget, cur)
		}
		fi, lErr := root.Lstat(cur)
		if lErr != nil {
			return nil, lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink disallowed in confined read (%s)", ErrForbiddenTarget, cur)
		}
	}
	fi, err := root.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular file %q rejected", ErrForbiddenTarget, clean)
	}
	if fileLinkCount(fi) > 1 {
		return nil, fmt.Errorf("%w: hardlinked file %q (nlink>1) rejected", ErrForbiddenTarget, clean)
	}
	f, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fStat, sErr := f.Stat(); sErr != nil || !os.SameFile(fi, fStat) || fileLinkCount(fStat) > 1 {
		return nil, fmt.Errorf("%w: file changed or hardlinked between lstat and open", ErrForbiddenTarget)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// IsDomainAllowed checks leading-dot suffix and exact-host matching per `egress_proxy.allowed_domains` (§5.1).
func IsDomainAllowed(hostOrAddr, allowedCSV string) bool {
	host := strings.TrimSpace(hostOrAddr)
	port := "443"
	if h, pt, err := net.SplitHostPort(host); err == nil {
		host, port = h, pt
	}
	domainOK, portOK := IsDomainAndPortAllowed(host, port, false, allowedCSV)
	return domainOK && portOK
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

// ReadHashRangeConfined reads a bounded line range with `LINE#HASH|text` tags using ReadFileConfined (#31, #66).
func ReadHashRangeConfined(workspaceRoot, relPath string, startLine, endLine int) (string, string, int, bool, error) {
	const maxRead = 512 << 10
	raw, err := ReadFileConfined(workspaceRoot, relPath, maxRead+1)
	if err != nil {
		return "", "", 0, false, err
	}
	truncated := len(raw) > maxRead
	if truncated {
		raw = raw[:maxRead]
	}
	sum := sha256.Sum256(raw)
	lines := strings.Split(string(raw), "\n")
	if startLine < 1 {
		startLine = 1
	}
	if endLine <= 0 || endLine > len(lines) {
		endLine = len(lines)
	}
	if endLine-startLine+1 > 200 {
		endLine = startLine + 199
		truncated = true
	}
	if startLine > len(lines) {
		return "", hex.EncodeToString(sum[:]), len(lines), truncated, nil
	}
	var b strings.Builder
	for i := startLine; i <= endLine; i++ {
		if i > startLine {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d#%s|%s", i, LineHash(lines[i-1]), lines[i-1])
	}
	return b.String(), hex.EncodeToString(sum[:]), len(lines), truncated, nil
}

type SearchHit struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Hash    string `json:"hash"`
	Snippet string `json:"snippet"`
}

// SearchWorkspaceConfined performs a bounded, symlink-free, secret-safe substring search (#31).
func SearchWorkspaceConfined(workspaceRoot, query string, maxHits int) ([]SearchHit, error) {
	if strings.TrimSpace(query) == "" {
		return []SearchHit{}, nil
	}
	if maxHits <= 0 || maxHits > 100 {
		maxHits = 50
	}
	hits := []SearchHit{}
	_ = filepath.WalkDir(workspaceRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || len(hits) >= maxHits {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, rErr := filepath.Rel(workspaceRoot, path)
		if rErr != nil || rel == "." {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == ".lake" || principal.IsForbiddenSecretPath(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if principal.IsForbiddenSecretPath(rel) {
			return nil
		}
		raw, fErr := ReadFileConfined(workspaceRoot, rel, 256<<10)
		if fErr != nil {
			return nil
		}
		for idx, ln := range strings.Split(string(raw), "\n") {
			if strings.Contains(ln, query) {
				snip := ln
				if len(snip) > 160 {
					snip = snip[:160]
				}
				hits = append(hits, SearchHit{Path: filepath.ToSlash(rel), Line: idx + 1, Hash: LineHash(ln), Snippet: snip})
				if len(hits) >= maxHits {
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	return hits, nil
}
