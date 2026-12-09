// Package capability implements LeanRein's zero-SDK native net/http wire dialects:
// openai_compat (OpenAI/Grok/OpenRouter/DeepSeek/Local), anthropic_messages, and google_genai.
package capability

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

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

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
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
	Model           string    `json:"model"`
	Messages        []Message `json:"messages"`
	MaxTokens       int       `json:"max_tokens,omitempty"`
	Temperature     *float64  `json:"temperature,omitempty"`
	Seed            *int64    `json:"seed,omitempty"`
	Logprobs        bool      `json:"logprobs,omitempty"`
	TopLogprobs     int       `json:"top_logprobs,omitempty"`
	DisableThinking bool      `json:"disable_thinking,omitempty"`
}

type ChatResponse struct {
	Model        string         `json:"model"`
	Content      string         `json:"content"`
	InputTokens  int64          `json:"input_tokens"`
	OutputTokens int64          `json:"output_tokens"`
	CostMicroUSD int64          `json:"cost_micro_usd"`
	LatencyMS    int64          `json:"latency_ms"`
	Logprobs     []TokenLogprob `json:"logprobs,omitempty"`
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
			return ChatResponse{}, fmt.Errorf("invalid loopback URL: %w", err)
		}
		h := u.Hostname()
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return ChatResponse{}, fmt.Errorf("loopback endpoint %s cannot dial non-loopback host %q", ep.ID, h)
		}
	}
	apiKey, err := ResolveSecret(ep.CredentialRef)
	if err != nil {
		return ChatResponse{}, err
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
