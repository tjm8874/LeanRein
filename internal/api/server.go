// Package api exposes LeanRein Public API v1 (`/api/v1/*`) over Go stdlib net/http
// with same-origin CSRF enforcement, transparency status, 6-tier usage, step rewind,
// and Streamable HTTP MCP (`POST /api/v1/mcp`).
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/mcp"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

type Server struct {
	ProjectID     string
	WorkspaceRoot string
	Cfg           *config.Config
	Store         *store.Store
	Client        *capability.Client
	Broker        *mcp.Broker
	StartedAt     time.Time
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("GET /api/v1/usage", s.handleUsage)
	mux.HandleFunc("POST /api/v1/runs/{run_id}/rewind", s.handleRewind)
	if s.Broker != nil {
		mux.Handle("/api/v1/mcp", s.Broker.StreamableHTTPHandler())
	}
	return s.originGuard(mux)
}

func (s *Server) originGuard(next http.Handler) http.Handler {
	allowed := strings.TrimSpace(s.Cfg.Server.AllowedOrigins.Setting)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" && allowed == "same-origin" {
			expectedHTTP := "http://" + r.Host
			expectedHTTPS := "https://" + r.Host
			if origin != expectedHTTP && origin != expectedHTTPS {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-origin request blocked by same-origin policy"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	reg, tot, trg, err := s.Store.SchemaCounts(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"product":        "LeanRein",
		"version":        "0.9.5",
		"regular_tables": reg,
		"total_tables":   tot,
		"triggers":       trg,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	decUp := s.Client != nil && s.Client.ProbeReachable("http://127.0.0.1:8081/v1")
	wrkUp := s.Client != nil && s.Client.ProbeReachable("http://127.0.0.1:8082/v1")
	_, errOR := capability.ResolveSecret("keychain:leanrein/openrouter_api_key")

	writeJSON(w, http.StatusOK, map[string]any{
		"product":                    "LeanRein",
		"version":                    "0.9.5",
		"project_id":                 s.ProjectID,
		"state":                      "ready",
		"last_heartbeat_at":          time.Now().Unix(),
		"exec_location":              s.Cfg.Server.DeploymentMode.Setting,
		"continues_if_laptop_closed": s.Cfg.Server.DeploymentMode.Setting == "cf_computer",
		"local_decision_8081_ready":  decUp,
		"local_worker_8082_ready":    wrkUp,
		"openrouter_key_configured":  errOR == nil,
		"tools_dropped":              []string{},
		"egress_denied_recent":       []string{},
		"model_regression_suspected": false,
	})
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	rep, err := s.Store.GetUsageReport(r.Context(), s.ProjectID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":             s.ProjectID,
		"daily_cap_micro_usd":    s.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
		"remaining_micro_usd":    s.Cfg.Security.DailyCloudBudgetMicroUSD.Setting - (rep.SettledMicroUSD + rep.ReservedMicro),
		"usage_report":           rep,
		"plan_quota_windows_bps": map[string]int{},
	})
}

func (s *Server) handleRewind(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	var body struct {
		StepNo int `json:"step_no"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	treeSHA, err := run.RewindToStep(r.Context(), s.Store, s.WorkspaceRoot, runID, body.StepNo)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run_id":            runID,
		"rewound_step_no":   body.StepNo,
		"restored_tree_sha": treeSHA,
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
