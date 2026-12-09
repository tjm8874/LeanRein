package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

type oaiRequest struct {
	Model              string         `json:"model"`
	Messages           []Message      `json:"messages"`
	MaxTokens          int            `json:"max_tokens,omitempty"`
	Temperature        *float64       `json:"temperature,omitempty"`
	Seed               *int64         `json:"seed,omitempty"`
	Logprobs           bool           `json:"logprobs,omitempty"`
	TopLogprobs        int            `json:"top_logprobs,omitempty"`
	Reasoning          map[string]any `json:"reasoning,omitempty"`
	ChatTemplateKwargs map[string]any `json:"chat_template_kwargs,omitempty"`
}

type oaiResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Logprobs *struct {
			Content []TokenLogprob `json:"content"`
		} `json:"logprobs"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64   `json:"prompt_tokens"`
		CompletionTokens int64   `json:"completion_tokens"`
		Cost             float64 `json:"cost"` // OpenRouter exact USD cost when present
	} `json:"usage"`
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
		return ChatResponse{}, fmt.Errorf("openai_compat request to %s failed: %w", ep.ID, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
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

	costMicro := int64(math.Round(parsed.Usage.Cost * 1_000_000))
	if costMicro == 0 && ep.TrustZone == "external_cloud" {
		// Conservative fallback accounting ($3/M input, $15/M output) when vendor omits inline cost
		costMicro = (parsed.Usage.PromptTokens*3 + parsed.Usage.CompletionTokens*15)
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
		Model:        modelUsed,
		Content:      parsed.Choices[0].Message.Content,
		InputTokens:  parsed.Usage.PromptTokens,
		OutputTokens: parsed.Usage.CompletionTokens,
		CostMicroUSD: costMicro,
		LatencyMS:    latencyMS,
		Logprobs:     lps,
	}, nil
}

func truncateErrBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 280 {
		return s[:280] + "..."
	}
	return s
}
