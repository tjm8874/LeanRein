package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"time"
)

// A valid JSON prefix at the byte limit does not establish end of response.
var ErrIncompleteResponse = errors.New("incomplete peer response")

func readChatBody(r io.Reader) ([]byte, error) {
	const limit = 8 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if len(b) > limit {
		return nil, ErrIncompleteResponse
	}
	return b, err
}

type oaiRequest struct {
	Model              string           `json:"model"`
	Messages           []Message        `json:"messages"`
	Tools              []map[string]any `json:"tools,omitempty"`
	MaxTokens          int              `json:"max_tokens,omitempty"`
	Temperature        *float64         `json:"temperature,omitempty"`
	Seed               *int64           `json:"seed,omitempty"`
	Logprobs           bool             `json:"logprobs,omitempty"`
	TopLogprobs        int              `json:"top_logprobs,omitempty"`
	Reasoning          map[string]any   `json:"reasoning,omitempty"`
	ChatTemplateKwargs map[string]any   `json:"chat_template_kwargs,omitempty"`
}

type oaiResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
		Logprobs *struct {
			Content []TokenLogprob `json:"content"`
		} `json:"logprobs"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int64    `json:"prompt_tokens"`
		CompletionTokens    int64    `json:"completion_tokens"`
		Cost                *float64 `json:"cost"` // nil=unknown, explicit 0.0=known zero (#37)
		PromptTokensDetails *struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
}

// isPreSendDialError reports whether err is guaranteed to have failed at DNS/TCP dial
// before any request bytes were written to the upstream provider (#67-5, #115).
func isPreSendDialError(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func (c *Client) chatOpenAICompat(ctx context.Context, ep Endpoint, apiKey string, req ChatRequest) (ChatResponse, error) {
	payload := oaiRequest{
		Model:       req.Model,
		Messages:    req.Messages,
		MaxTokens:   req.MaxTokens,
		Temperature: req.Temperature,
		Seed:        req.Seed,
		Logprobs:    req.Logprobs,
		TopLogprobs: req.TopLogprobs,
	}
	if len(req.Tools) > 0 {
		for _, td := range req.Tools {
			payload.Tools = append(payload.Tools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        td.Name,
					"description": td.Description,
					"parameters":  td.Parameters,
				},
			})
		}
	}
	if req.DisableThinking {
		if ep.TrustZone == "loopback" {
			payload.ChatTemplateKwargs = map[string]any{"enable_thinking": false}
		} else if strings.Contains(ep.BaseURL, "openrouter.ai") {
			payload.Reasoning = map[string]any{"effort": "low"}
		}
	}

	rawReq, err := json.Marshal(payload)
	if err != nil {
		return ChatResponse{}, err
	}
	endpointURL := strings.TrimRight(ep.BaseURL, "/") + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(rawReq))
	if err != nil {
		return ChatResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}
	if strings.Contains(ep.BaseURL, "openrouter.ai") {
		httpReq.Header.Set("HTTP-Referer", "https://github.com/tjm8874/LeanRein")
		httpReq.Header.Set("X-Title", "LeanRein")
	}

	t0 := time.Now()
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		// (#67-5, #115) Classify dial/DNS failures as ErrPreSend so pre-connect errors refund instead of billing
		if isPreSendDialError(err) {
			return ChatResponse{}, fmt.Errorf("%w: openai_compat %s dial failed: %v", ErrPreSend, ep.ID, err)
		}
		return ChatResponse{}, fmt.Errorf("openai_compat request to %s failed: %w", ep.ID, err)
	}
	defer resp.Body.Close()

	body, err := readChatBody(resp.Body)
	if err != nil {
		return ChatResponse{}, err
	}
	latencyMS := time.Since(t0).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResponse{}, fmt.Errorf("openai_compat %s HTTP %d: %s", ep.ID, resp.StatusCode, truncateErrBody(body))
	}

	var parsed oaiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ChatResponse{}, fmt.Errorf("openai_compat decode: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return ChatResponse{}, fmt.Errorf("openai_compat %s returned 0 choices", ep.ID)
	}

	if req.RequireComplete && (parsed.Choices[0].FinishReason == "length" || parsed.Choices[0].FinishReason == "content_filter") {
		return ChatResponse{}, ErrIncompleteResponse
	}
	// (#37) Distinguish explicit cost=0 (CostKnown=true) from missing cost (nil); validate cache read <= input
	var cacheRead int64
	if parsed.Usage.PromptTokensDetails != nil {
		cacheRead = parsed.Usage.PromptTokensDetails.CachedTokens
	}
	if parsed.Usage.PromptTokens < 0 || parsed.Usage.CompletionTokens < 0 || cacheRead < 0 || cacheRead > parsed.Usage.PromptTokens {
		return ChatResponse{}, fmt.Errorf("openai_compat %s inconsistent usage tokens (in=%d out=%d cached=%d)", ep.ID, parsed.Usage.PromptTokens, parsed.Usage.CompletionTokens, cacheRead)
	}
	var costMicro int64
	costKnown := false
	if parsed.Usage.Cost != nil && *parsed.Usage.Cost >= 0 {
		costMicro = int64(math.Round(*parsed.Usage.Cost * 1_000_000))
		costKnown = true
	} else if ep.TrustZone == "external_cloud" {
		// Conservative fallback accounting ($3/M input, $15/M output) when vendor omits inline cost
		costMicro = (parsed.Usage.PromptTokens*3 + parsed.Usage.CompletionTokens*15)
	}

	var tcs []ToolCall
	for _, tc := range parsed.Choices[0].Message.ToolCalls {
		tcs = append(tcs, ToolCall{
			ID:                tc.ID,
			Name:              tc.Function.Name,
			CanonicalArgsJSON: tc.Function.Arguments,
			CanonicalArgsHash: HashToolArgs(tc.Function.Arguments),
		})
	}
	var lps []TokenLogprob
	if parsed.Choices[0].Logprobs != nil {
		lps = parsed.Choices[0].Logprobs.Content
	}
	modelUsed := parsed.Model
	if modelUsed == "" {
		modelUsed = req.Model
	}
	return ChatResponse{
		Model:           modelUsed,
		Content:         parsed.Choices[0].Message.Content,
		ToolCalls:       tcs,
		InputTokens:     parsed.Usage.PromptTokens,
		OutputTokens:    parsed.Usage.CompletionTokens,
		CacheReadTokens: cacheRead,
		CostKnown:       costKnown,
		CostMicroUSD:    costMicro,
		LatencyMS:       latencyMS,
		Logprobs:        lps,
	}, nil
}

func truncateErrBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 280 {
		return s[:280] + "..."
	}
	return s
}
