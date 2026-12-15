package api

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/automation"
	"github.com/tjm8874/LeanRein/internal/principal"
	"github.com/tjm8874/LeanRein/internal/profile"
	"github.com/tjm8874/LeanRein/internal/tools"
)

func (s *Server) registerPhase3ContainmentAndPWARoutes(mux *http.ServeMux) {
	// Phase 3 Containment: OS Sandbox, Egress Domain Suggestions, Gate-0 SCM Proxy, Merge Queue & Quarantine
	mux.HandleFunc("POST /api/v1/sandbox/exec", s.handleSandboxExec)
	mux.HandleFunc("GET /api/v1/egress/suggest", s.handleEgressSuggest)
	mux.HandleFunc("POST /api/v1/scm/validate", s.handleSCMValidate)
	mux.HandleFunc("POST /api/v1/merge-queue", s.handleEnqueueMerge)
	mux.HandleFunc("POST /api/v1/merge-queue/complete", s.handleCompleteMerge)
	mux.HandleFunc("POST /api/v1/memory/write", s.handleGovernedMemoryWrite)
	mux.HandleFunc("POST /api/v1/skills/quarantine", s.handleQuarantineSkill)

	// Decoupled Zero-Secret Web / Mobile PWA static surface (`web/*`)
	sub, err := fs.Sub(leanrein.WebPWA, "web")
	if err == nil {
		fileSrv := http.FileServer(http.FS(sub))
		mux.Handle("/", fileSrv)
	}
}

func prepareEphemeralSandboxWorktree(workspaceRoot, dbPath string) (string, func(), error) {
	tmpWT, err := os.MkdirTemp("", "leanrein-api-wt-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpWT) }
	if workspaceRoot == "" {
		return tmpWT, cleanup, nil
	}
	cleanDB := ""
	if dbPath != "" && dbPath != ":memory:" {
		if absDB, err := filepath.Abs(dbPath); err == nil {
			cleanDB = filepath.Clean(absDB)
		} else {
			cleanDB = filepath.Clean(dbPath)
		}
	}
	absWS := workspaceRoot
	if a, err := filepath.Abs(workspaceRoot); err == nil {
		absWS = a
	}
	_ = filepath.WalkDir(absWS, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || path == absWS {
			return nil
		}
		if cleanDB != "" && (filepath.Clean(path) == cleanDB || filepath.Clean(path) == filepath.Dir(cleanDB)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(absWS, path)
		if err != nil {
			return nil
		}
		if d.IsDir() && (rel == ".git" || rel == ".leanrein" || rel == "dist" || rel == "node_modules") {
			if rel == ".git" {
				// Seed an empty read-only .git dir in ephemeral worktree so git config writes fail with EPERM (#17)
				_ = os.MkdirAll(filepath.Join(tmpWT, ".git"), 0o755)
			}
			return filepath.SkipDir
		}
		// Never copy secret files/dirs (`.env*`, `.ssh`, `.aws`, `.npmrc`, `.netrc`, `api.token`, `*.pem`, `*.db`) (#45)
		if principal.IsForbiddenSecretPath(rel) || tools.IsSecretWorktreeFile(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		dst := filepath.Join(tmpWT, rel)
		if d.IsDir() {
			_ = os.MkdirAll(dst, 0o755)
			return nil
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil && fi.Size() <= 2*1024*1024 {
				if raw, err := tools.ReadFileConfined(absWS, rel, 2<<20); err == nil {
					_ = os.MkdirAll(filepath.Dir(dst), 0o755)
					_ = os.WriteFile(dst, raw, fi.Mode().Perm())
				}
			}
		}
		return nil
	})
	return tmpWT, cleanup, nil
}

func (s *Server) handleSandboxExec(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Command    []string `json:"command"`
		TimeoutSec int      `json:"timeout_sec"`
		UseProxy   bool     `json:"use_egress_proxy"`
		ExtraEnv   []string `json:"extra_env"`
	}
	if err := decodeJSON(r, &body); err != nil || len(body.Command) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "non-empty command array required"})
		return
	}
	execWT, cleanupWT, err := prepareEphemeralSandboxWorktree(s.WorkspaceRoot, s.Store.DBPath())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer cleanupWT()

	proxyPort := 0
	if body.UseProxy {
		px, err := tools.StartEgressProxy(func() (string, string, string, error) {
			var infEg, chEg string
			qErr := s.Store.DB().QueryRowContext(r.Context(),
				"SELECT inference_egress, channel_connector_egress FROM projects WHERE id = ?", s.ProjectID,
			).Scan(&infEg, &chEg)
			return infEg, chEg, s.Cfg.EgressProxy.AllowedDomains.Setting, qErr
		}, s.EgressAudit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		s.RegisterEgressProxy(px)
		defer func() {
			s.UnregisterEgressProxy(px)
			_ = px.Close()
		}()
		proxyPort = px.Port()
	}

	to := 10 * time.Second
	if body.TimeoutSec > 0 && body.TimeoutSec <= 60 {
		to = time.Duration(body.TimeoutSec) * time.Second
	}
	var protectedDirs []string
	if dbp := s.Store.DBPath(); dbp != "" && dbp != ":memory:" {
		protectedDirs = append(protectedDirs, filepath.Dir(dbp), dbp)
	}
	if s.WorkspaceRoot != "" {
		protectedDirs = append(protectedDirs, filepath.Join(s.WorkspaceRoot, ".leanrein"))
	}
	res, err := tools.RunSandboxed(r.Context(), tools.SandboxSpec{
		WorktreeDir:        execWT,
		Command:            body.Command,
		EgressProxyPort:    proxyPort,
		Timeout:            to,
		ExtraEnv:           body.ExtraEnv,
		ProtectedStateDirs: protectedDirs,
	})
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, tools.ErrSandboxUnavailable) {
			code = http.StatusServiceUnavailable
		} else if errors.Is(err, tools.ErrForbiddenSandboxEnv) || strings.Contains(err.Error(), "worktree_dir") {
			code = http.StatusBadRequest
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleEgressSuggest(w http.ResponseWriter, _ *http.Request) {
	recent := s.EgressAudit.Recent()
	writeJSON(w, http.StatusOK, map[string]any{
		"denied_recent":     recent,
		"suggested_domains": tools.SuggestAllowedDomains(recent),
	})
}

func (s *Server) handleSCMValidate(w http.ResponseWriter, r *http.Request) {
	var req automation.SCMActionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.ProjectID == "" {
		req.ProjectID = s.ProjectID
	}
	req.RepoDir = s.WorkspaceRoot
	req.MaxAutoIssuesPerDay = int(s.Cfg.CollabAndFactory.MaxAutoIssuesPerDay.Setting)
	effID, err := automation.ValidateAndRecordSCM(r.Context(), s.Store, req)
	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, automation.ErrTrustCoreProtected) || errors.Is(err, automation.ErrProtectedBranch) {
			code = http.StatusForbidden
		} else if errors.Is(err, automation.ErrRateLimitExceeded) {
			code = http.StatusTooManyRequests
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"effect_id": effID, "status": "prepared"})
}

func (s *Server) handleEnqueueMerge(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetRef string `json:"target_ref"`
		PRRef     string `json:"pr_ref"`
		HeadSHA   string `json:"head_sha"`
	}
	if err := decodeJSON(r, &body); err != nil || body.PRRef == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "pr_ref required"})
		return
	}
	pos, err := automation.EnqueueMerge(r.Context(), s.Store, s.ProjectID, body.TargetRef, body.PRRef, body.HeadSHA)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"pr_ref": body.PRRef, "position": pos, "status": "queued"})
}

func (s *Server) handleCompleteMerge(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PRRef     string `json:"pr_ref"`
		TargetRef string `json:"target_ref"`
		HeadSHA   string `json:"head_sha"`
	}
	if err := decodeJSON(r, &body); err != nil || body.PRRef == "" || strings.TrimSpace(body.HeadSHA) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "pr_ref and head_sha required"})
		return
	}
	if err := automation.CompleteMerge(r.Context(), s.Store, s.ProjectID, body.PRRef, body.TargetRef, body.HeadSHA); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pr_ref": body.PRRef, "head_sha": body.HeadSHA, "status": "merged"})
}

func (s *Server) handleGovernedMemoryWrite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ScopePath        string               `json:"scope_path"`
		Content          string               `json:"content"`
		RunID            string               `json:"run_id"`
		TaintSummary     string               `json:"taint_summary"`
		TaintClass       principal.TaintClass `json:"taint_class"`
		ManualOwnerWrite bool                 `json:"manual_owner_write,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TaintClass != "" {
		if _, err := principal.ParseTaintClass(string(body.TaintClass)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	res, err := profile.WriteMemoryGoverned(r.Context(), s.Store, s.ProjectID, body.ScopePath, body.Content, body.RunID, body.TaintSummary, body.TaintClass, body.ManualOwnerWrite)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleQuarantineSkill(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SkillID   string `json:"skill_id"`
		SourceURI string `json:"source_uri"`
		Body      string `json:"body"`
	}
	if err := decodeJSON(r, &body); err != nil || body.SkillID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "skill_id required"})
		return
	}
	findings, err := profile.ScanAndQuarantineSkill(r.Context(), s.Store, body.SkillID, body.SourceURI, body.Body)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"skill_id": body.SkillID, "status": "pending", "findings": findings})
}
