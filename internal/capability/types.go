// Package capability implements LeanRein's zero-SDK native net/http wire dialects:
// openai_compat (OpenAI/Grok/OpenRouter/DeepSeek/Local), anthropic_messages, and google_genai.
package capability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrPreSend marks failures guaranteed to occur before any bytes reached the upstream provider (#36).
var ErrPreSend = errors.New("pre-send inference error")

type Dialect string

const (
	DialectOpenAICompat      Dialect = "openai_compat"
	DialectAnthropicMessages Dialect = "anthropic_messages"
	DialectGoogleGenAI       Dialect = "google_genai"
)

type Endpoint struct {
	ID            string  `json:"id"`
	Dialect       Dialect `json:"dialect"`
	BaseURL       string  `json:"base_url"`
	CredentialRef string  `json:"credential_ref"`
	DefaultModel  string  `json:"default_model"`
	ModelFamily   string  `json:"model_family"`
	TrustZone     string  `json:"trust_zone"` // loopback | trusted_lan | external_cloud
}

type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type ToolCall struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	CanonicalArgsJSON string `json:"canonical_args_json"`
	CanonicalArgsHash string `json:"canonical_args_hash"`
	ThoughtSignature  string `json:"thought_signature,omitempty"`
}

func HashToolArgs(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolName   string     `json:"name,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

type CandidateLogprob struct {
	Token   string  `json:"token"`
	Logprob float64 `json:"logprob"`
}

type TokenLogprob struct {
	Token       string             `json:"token"`
	Logprob     float64            `json:"logprob"`
	TopLogprobs []CandidateLogprob `json:"top_logprobs,omitempty"`
}

type ChatRequest struct {
	RequireComplete bool             `json:"-"`
	Model           string           `json:"model"`
	Messages        []Message        `json:"messages"`
	Tools           []ToolDefinition `json:"tools,omitempty"`
	CachePrefix     bool             `json:"cache_prefix,omitempty"`
	MaxTokens       int              `json:"max_tokens,omitempty"`
	Temperature     *float64         `json:"temperature,omitempty"`
	Seed            *int64           `json:"seed,omitempty"`
	Logprobs        bool             `json:"logprobs,omitempty"`
	TopLogprobs     int              `json:"top_logprobs,omitempty"`
	DisableThinking bool             `json:"disable_thinking,omitempty"`
}

type ChatResponse struct {
	Model               string         `json:"model"`
	Content             string         `json:"content"`
	ToolCalls           []ToolCall     `json:"tool_calls,omitempty"`
	InputTokens         int64          `json:"input_tokens"`
	OutputTokens        int64          `json:"output_tokens"`
	CacheReadTokens     int64          `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens int64          `json:"cache_creation_tokens,omitempty"`
	CostKnown           bool           `json:"cost_known"`
	CostMicroUSD        int64          `json:"cost_micro_usd"`
	LatencyMS           int64          `json:"latency_ms"`
	Logprobs            []TokenLogprob `json:"logprobs,omitempty"`
}

type Client struct {
	httpClient *http.Client
	dialTimout time.Duration
}

func NewClient(dialTimeout, requestTimeout time.Duration) *Client {
	if dialTimeout <= 0 {
		dialTimeout = 200 * time.Millisecond
	}
	if requestTimeout <= 0 {
		requestTimeout = 120 * time.Second
	}
	// External cloud HTTPS DNS+TCP dial uses 10s; c.dialTimout (default 200ms) is
	// strictly reserved for fast local/LAN mesh reachability probing (ProbeReachable).
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			host := req.URL.Hostname()
			if host == "127.0.0.1" || host == "localhost" || host == "::1" {
				return nil, nil // Never proxy loopback inference traffic
			}
			return http.ProxyFromEnvironment(req)
		},
		DialContext:         dialer.DialContext,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{
		httpClient: &http.Client{Transport: tr, Timeout: requestTimeout},
		dialTimout: dialTimeout,
	}
}

func (c *Client) Chat(ctx context.Context, ep Endpoint, req ChatRequest) (ChatResponse, error) {
	if req.Model == "" {
		req.Model = ep.DefaultModel
	}
	if ep.TrustZone == "loopback" {
		u, err := url.Parse(ep.BaseURL)
		if err != nil {
			return ChatResponse{}, fmt.Errorf("%w: invalid loopback URL: %v", ErrPreSend, err)
		}
		h := u.Hostname()
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return ChatResponse{}, fmt.Errorf("%w: loopback endpoint %s cannot dial non-loopback host %q", ErrPreSend, ep.ID, h)
		}
	}
	apiKey, err := ResolveSecret(ep.CredentialRef)
	if err != nil {
		return ChatResponse{}, fmt.Errorf("%w: %v", ErrPreSend, err)
	}

	switch ep.Dialect {
	case DialectOpenAICompat, "":
		return c.chatOpenAICompat(ctx, ep, apiKey, req)
	case DialectAnthropicMessages:
		return c.chatAnthropic(ctx, ep, apiKey, req)
	case DialectGoogleGenAI:
		return c.chatGoogleGenAI(ctx, ep, apiKey, req)
	default:
		return ChatResponse{}, fmt.Errorf("unsupported wire dialect %q", ep.Dialect)
	}
}

// ProbeReachable performs a fast dial probe (`probe_dial_timeout_ms`, default 200ms).
func (c *Client) ProbeReachable(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	hostPort := u.Host
	if !strings.Contains(hostPort, ":") {
		if u.Scheme == "https" {
			hostPort += ":443"
		} else {
			hostPort += ":80"
		}
	}
	conn, err := net.DialTimeout("tcp", hostPort, c.dialTimout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
