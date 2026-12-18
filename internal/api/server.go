package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/mcp"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/session"
	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

const ReleaseVersion = "1.19.0"

type Server struct {
	ProjectID     string
	WorkspaceRoot string
	Cfg           *config.Config
	Store         *store.Store
	Client        *capability.Client
	Broker        *mcp.Broker
	EgressAudit   *tools.EgressAuditRing
	Auth          *AuthManager
	StartedAt     time.Time

	loopMu       sync.Mutex
	toolsDropped []string

	proxyMu       sync.Mutex
	activeProxies map[*tools.EgressProxy]struct{}
}

func (s *Server) RegisterEgressProxy(px *tools.EgressProxy) {
	if px == nil {
		return
	}
	s.proxyMu.Lock()
	if s.activeProxies == nil {
		s.activeProxies = make(map[*tools.EgressProxy]struct{})
	}
	s.activeProxies[px] = struct{}{}
	s.proxyMu.Unlock()
}

func (s *Server) UnregisterEgressProxy(px *tools.EgressProxy) {
	if px == nil {
		return
	}
	s.proxyMu.Lock()
	delete(s.activeProxies, px)
	s.proxyMu.Unlock()
}

// RevokeAllEgressTunnels closes all in-flight CONNECT tunnels across live EgressProxy instances (#13).
func (s *Server) RevokeAllEgressTunnels() int {
	s.proxyMu.Lock()
	list := make([]*tools.EgressProxy, 0, len(s.activeProxies))
	for px := range s.activeProxies {
		list = append(list, px)
	}
	s.proxyMu.Unlock()

	revoked := 0
	for _, px := range list {
		revoked += px.RevokeActiveTunnels()
	}
	return revoked
}

func (s *Server) EnsureAuth() *AuthManager {
	if s.Auth == nil {
		s.Auth = NewAuthManager("")
	}
	return s.Auth
}

func (s *Server) Handler() http.Handler {
	if s.EgressAudit == nil {
		s.EgressAudit = tools.NewEgressAuditRing(32)
	}
	s.EnsureAuth()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/auth/session", s.handleIssueSession)
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("GET /api/v1/config", s.handleGetConfig)
	mux.HandleFunc("POST /api/v1/config/effective", s.handleResolveEffectiveConfig)
	mux.HandleFunc("GET /api/v1/usage", s.handleUsage)
	mux.HandleFunc("POST /api/v1/quota-windows", s.handleUpsertQuotaWindow)
	mux.HandleFunc("POST /api/v1/budget/reserve", s.handleBudgetReserve)
	mux.HandleFunc("POST /api/v1/budget/settle", s.handleBudgetSettle)

	s.registerDeviceAndApprovalRoutes(mux)
	s.registerSessionAndRunRoutes(mux)
	mux.HandleFunc("GET /api/v1/sessions", s.handleListSessions)
	s.registerCollabAndReleaseRoutes(mux)
	s.registerPhase3ContainmentAndPWARoutes(mux)
	s.registerV120Routes(mux)

	if s.Store != nil {
		_, _, _ = s.Store.RecoverStaleRunsAndLeases(context.Background(), 300)
	}
	if s.Broker != nil {
		mux.Handle("/api/v1/mcp", s.Broker.AuthenticatedHTTP(authenticatedPrincipal))
	}
	return s.securityAndOriginGuard(mux)
}

func (s *Server) securityAndOriginGuard(next http.Handler) http.Handler {
	allowed := strings.TrimSpace(s.Cfg.Server.AllowedOrigins.Setting)
	bindAddr := strings.TrimSpace(s.Cfg.Server.BindAddr.Setting)
	authMgr := s.EnsureAuth()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")

		// 1. Strict Host allowlist blocks DNS-rebinding attacks even when Host==Origin (#15)
		if !isAllowedHost(r.Host, bindAddr) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "disallowed Host header (DNS rebinding guard)"})
			return
		}

		// 2. Origin & Fetch Metadata CSRF defense
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" && allowed == "same-origin" {
			expectedHTTP := "http://" + r.Host
			expectedHTTPS := "https://" + r.Host
			if origin != expectedHTTP && origin != expectedHTTPS {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-origin request blocked by same-origin policy"})
				return
			}
		}
		if site := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); site == "cross-site" && r.Method != http.MethodGet {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-site state mutation blocked by Fetch Metadata"})
			return
		}

		// 3. Mandatory authentication on ALL `/api/v1/*` and `/api/v1/mcp` endpoints (#15)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			principalID, authKind, ok := authMgr.AuthenticateRequest(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required (Bearer API/session token)"})
				return
			}
			// Browser session-token state mutations MUST supply an allowed Origin header (#15)
			if authKind == AuthKindSessionToken && r.Method != http.MethodGet && r.Method != http.MethodHead && origin == "" {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "Origin header required for browser session mutations"})
				return
			}
			ctx := context.WithValue(r.Context(), authPrincipalKey{}, principalID)
			ctx = context.WithValue(ctx, authKindKey{}, authKind)
			r = r.WithContext(ctx)
		}

		s.serveWithIdempotency(w, r, next)
	})
}

func (s *Server) handleIssueSession(w http.ResponseWriter, r *http.Request) {
	_, authKind := authenticatedPrincipal(r.Context())
	if authKind != AuthKindAdminToken {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin API token required to mint session tokens"})
		return
	}
	var body struct {
		PrincipalID string `json:"principal_id"`
		TTLSec      int64  `json:"ttl_sec"`
	}
	_ = decodeJSON(r, &body)
	if body.PrincipalID == "" {
		body.PrincipalID = "human:owner"
	}
	tok := s.EnsureAuth().IssueSessionToken(body.PrincipalID, body.TTLSec)
	writeJSON(w, http.StatusCreated, map[string]any{
		"session_token": tok,
		"principal_id":  body.PrincipalID,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	reg, tot, trg, digest, err := s.Store.VerifyKernelIntegrity(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status":         "error",
			"error":          err.Error(),
			"regular_tables": reg,
			"total_tables":   tot,
			"triggers":       trg,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                "ok",
		"product":               "LeanRein",
		"version":               ReleaseVersion,
		"schema_version":        "0.9.5",
		"regular_tables":        reg,
		"total_tables":          tot,
		"triggers":              trg,
		"trigger_digest_sha256": digest,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	decUp := s.Client != nil && s.Client.ProbeReachable("http://127.0.0.1:8081/v1")
	wrkUp := s.Client != nil && s.Client.ProbeReachable("http://127.0.0.1:8082/v1")
	_, errOR := capability.ResolveSecret("keychain:leanrein/openrouter_api_key")
	staleRuns := 0
	canaryRegressed := false
	if s.Store != nil {
		staleRuns = s.Store.CountStaleRuns(r.Context(), 300)
		var c int
		_ = s.Store.DB().QueryRowContext(r.Context(),
			`SELECT COALESCE((SELECT error_class = 'canary_regression' FROM run_spans JOIN runs USING(run_id)
            WHERE billing_project_id = ? AND kind = 'route_decision' AND error_class IN ('canary_regression','canary_ok')
            ORDER BY run_spans.rowid DESC LIMIT 1),0)`, s.ProjectID,
		).Scan(&c)
		canaryRegressed = c > 0
	}
	s.loopMu.Lock()
	dropped := make([]string, len(s.toolsDropped))
	copy(dropped, s.toolsDropped)
	s.loopMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"product":                    "LeanRein",
		"version":                    ReleaseVersion,
		"schema_version":             "0.9.5",
		"project_id":                 s.ProjectID,
		"state":                      "ready",
		"last_heartbeat_at":          time.Now().Unix(),
		"exec_location":              s.Cfg.Server.DeploymentMode.Setting,
		"continues_if_laptop_closed": s.Cfg.Server.DeploymentMode.Setting == "cf_computer",
		"local_decision_8081_ready":  decUp,
		"local_worker_8082_ready":    wrkUp,
		"openrouter_key_configured":  errOR == nil,
		"tools_dropped":              dropped,
		"egress_denied_recent":       s.EgressAudit.Recent(),
		"instruction_files":          session.InspectInstructionFiles(s.WorkspaceRoot),
		"model_regression_suspected": canaryRegressed,
		"stale_runs_count":           staleRuns,
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	var raw map[string]any
	_ = json.Unmarshal(leanrein.DefaultConfigJSON, &raw)
	leafCount := 0
	for k, secVal := range raw {
		if k == "schema_version" || k == "extensions" {
			continue
		}
		if secMap, ok := secVal.(map[string]any); ok {
			for _, lv := range secMap {
				if lm, ok := lv.(map[string]any); ok {
					if _, dOK := lm["Description"]; dOK {
						leafCount++
					}
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"leaf_count":    leafCount,
		"owner_ceiling": s.Cfg.OwnerCeiling(),
		"config":        raw,
	})
}

func (s *Server) handleResolveEffectiveConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ceiling   *config.EffectiveSecurity `json:"ceiling,omitempty"`
		Requested config.EffectiveSecurity  `json:"requested"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ceil := s.Cfg.OwnerCeiling()
	if body.Ceiling != nil {
		ceil = *body.Ceiling
	}
	eff := config.ResolveEffective(ceil, body.Requested)
	writeJSON(w, http.StatusOK, map[string]any{
		"ceiling":   ceil,
		"requested": body.Requested,
		"effective": eff,
	})
}

func EvaluateQuotaAction(usedBps int) string {
	if policy.ShouldEvacuateQuota(usedBps / 100) {
		return "checkpoint_and_evacuate"
	}
	if usedBps >= 8000 {
		return "block_new_factory_batch"
	}
	return "proceed"
}

func (s *Server) handleUpsertQuotaWindow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ConnectorID string `json:"connector_id"`
		WindowKind  string `json:"window_kind"`
		UsedBps     int    `json:"used_bps"`
		Source      string `json:"source"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Source == "" {
		body.Source = "manual"
	}
	if err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO plan_quota_windows(connector_id, window_kind, used_bps, resets_at, observed_at, source)
			 VALUES (?, ?, ?, NULL, ?, ?)
			 ON CONFLICT(connector_id, window_kind) DO UPDATE SET used_bps = excluded.used_bps, observed_at = excluded.observed_at`,
			body.ConnectorID, body.WindowKind, body.UsedBps, time.Now().Unix(), body.Source,
		)
		return e
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connector_id": body.ConnectorID,
		"window_kind":  body.WindowKind,
		"used_bps":     body.UsedBps,
		"action":       EvaluateQuotaAction(body.UsedBps),
	})
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	rep, err := s.Store.GetUsageReport(r.Context(), s.ProjectID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	rows, _ := s.Store.DB().QueryContext(r.Context(),
		"SELECT connector_id, window_kind, used_bps FROM plan_quota_windows ORDER BY connector_id, window_kind")
	var windows []map[string]any
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var cid, wk string
			var bps int
			if rows.Scan(&cid, &wk, &bps) == nil {
				windows = append(windows, map[string]any{
					"connector_id": cid,
					"window_kind":  wk,
					"used_bps":     bps,
					"action":       EvaluateQuotaAction(bps),
				})
			}
		}
	}
	slots, approxTok := session.AssemblePromptPrefix(session.PrefixSlots{System: "LeanRein Sovereign Core"})
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":              s.ProjectID,
		"daily_cap_micro_usd":     s.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
		"remaining_micro_usd":     s.Cfg.Security.DailyCloudBudgetMicroUSD.Setting - (rep.SettledMicroUSD + rep.ReservedMicro),
		"usage_report":            rep,
		"plan_quota_windows":      windows,
		"prompt_prefix_breakdown": slots,
		"prompt_approx_tokens":    approxTok,
	})
}

func (s *Server) handleBudgetReserve(w http.ResponseWriter, r *http.Request) {
	var req store.ReserveRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	authedPrincipal, _ := authenticatedPrincipal(r.Context())
	if req.ProjectID == "" {
		req.ProjectID = s.ProjectID
	}
	req.PrincipalID = authedPrincipal
	if req.EndpointID == "" {
		req.EndpointID = "openrouter-grok"
	}
	if req.Model == "" {
		req.Model = "x-ai/grok-4.7"
	}
	// Enforce server-authoritative Owner Ceiling & UTC clock (caller caps can only tighten!) (#14)
	req.ServerOwnerCap = s.Cfg.Security.DailyCloudBudgetMicroUSD.Setting
	req.ServerStepCap = 1_000_000
	req.AccountingDayUTC = ""

	if err := s.Store.Reserve6Tier(r.Context(), req); err != nil {
		code := http.StatusConflict
		if errors.Is(err, store.ErrBudgetExceeded) {
			code = http.StatusPaymentRequired
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reservation_id": req.ReservationID, "status": "reserved"})
}

func (s *Server) handleBudgetSettle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ReservationID  string `json:"reservation_id"`
		ActualMicroUSD int64  `json:"actual_micro_usd"`
		InputTokens    int64  `json:"input_tokens"`
		OutputTokens   int64  `json:"output_tokens"`
		LatencyMS      int64  `json:"latency_ms"`
		Refund         bool   `json:"refund"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.Store.SettleReservation(r.Context(), body.ReservationID, body.ActualMicroUSD, body.InputTokens, body.OutputTokens, body.LatencyMS, body.Refund); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reservation_id": body.ReservationID, "status": "settled"})
}

func decodeJSON(r *http.Request, dst any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(dst)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := policy.MaxScanRows
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid limit"})
			return
		}
		limit = v
	}
	var after *store.SessionIndexCursor
	if rawCur := strings.TrimSpace(q.Get("cursor")); rawCur != "" {
		raw, err := base64.RawURLEncoding.DecodeString(rawCur)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid cursor"})
			return
		}
		var cur store.SessionIndexCursor
		if err := json.Unmarshal(raw, &cur); err != nil || cur.SessionID == "" ||
			(cur.HasRun != 0 && cur.HasRun != 1) || (cur.HasRun == 0 && cur.RunID != "") || (cur.HasRun == 1 && cur.RunID == "") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid cursor"})
			return
		}
		after = &cur
	}
	page, err := s.Store.SessionIndex(r.Context(), s.ProjectID, after, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "session index unavailable"})
		return
	}
	nextCursor := ""
	if page.HasMore && page.Next != nil {
		if raw, err := json.Marshal(page.Next); err == nil {
			nextCursor = base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":  s.ProjectID,
		"sessions":    page.Sessions,
		"has_more":    page.HasMore,
		"next_cursor": nextCursor,
	})
}
