package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (c *Client) chatAnthropic(ctx context.Context, ep Endpoint, apiKey string, req ChatRequest) (ChatResponse, error) {
	var sysParts []string
	var msgs []Message
	for _, m := range req.Messages {
		if m.Role == "system" {
			sysParts = append(sysParts, m.Content)
		} else {
			msgs = append(msgs, m)
		}
	}
	maxToks := req.MaxTokens
	if maxToks <= 0 {
		maxToks = 1024
	}
	bodyMap := map[string]any{
		"model":      req.Model,
		"max_tokens": maxToks,
		"messages":   msgs,
	}
	if len(sysParts) > 0 {
		bodyMap["system"] = strings.Join(sysParts, "\n\n")
	}
	if req.Temperature != nil {
		bodyMap["temperature"] = *req.Temperature
	}

	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return ChatResponse{}, err
	}
	endpointURL := strings.TrimRight(ep.BaseURL, "/") + "/messages"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(raw))
	if err != nil {
		return ChatResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	if apiKey != "" {
		httpReq.Header.Set("x-api-key", apiKey)
	}

	t0 := time.Now()
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return ChatResponse{}, fmt.Errorf("anthropic_messages %s failed: %w", ep.ID, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return ChatResponse{}, err
	}
	latencyMS := time.Since(t0).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResponse{}, fmt.Errorf("anthropic_messages %s HTTP %d: %s", ep.ID, resp.StatusCode, truncateErrBody(respBytes))
	}

	var parsed struct {
		Model   string `json:"model"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return ChatResponse{}, err
	}
	var out strings.Builder
	for _, blk := range parsed.Content {
		if blk.Type == "text" {
			out.WriteString(blk.Text)
		}
	}
	return ChatResponse{
		Model:        parsed.Model,
		Content:      out.String(),
		InputTokens:  parsed.Usage.InputTokens,
		OutputTokens: parsed.Usage.OutputTokens,
		CostMicroUSD: parsed.Usage.InputTokens*3 + parsed.Usage.OutputTokens*15,
		LatencyMS:    latencyMS,
	}, nil
}

func (c *Client) chatGoogleGenAI(ctx context.Context, ep Endpoint, apiKey string, req ChatRequest) (ChatResponse, error) {
	type part struct {
		Text string `json:"text"`
	}
	type content struct {
		Role  string `json:"role,omitempty"`
		Parts []part `json:"parts"`
	}
	var sysParts []part
	var contents []content
	for _, m := range req.Messages {
		switch m.Role {
		case "system":
			sysParts = append(sysParts, part{Text: m.Content})
		case "assistant":
			contents = append(contents, content{Role: "model", Parts: []part{{Text: m.Content}}})
		default:
			contents = append(contents, content{Role: "user", Parts: []part{{Text: m.Content}}})
		}
	}
	bodyMap := map[string]any{"contents": contents}
	if len(sysParts) > 0 {
		bodyMap["systemInstruction"] = map[string]any{"parts": sysParts}
	}
	genCfg := map[string]any{}
	if req.MaxTokens > 0 {
		genCfg["maxOutputTokens"] = req.MaxTokens
	}
	if req.Temperature != nil {
		genCfg["temperature"] = *req.Temperature
	}
	if len(genCfg) > 0 {
		bodyMap["generationConfig"] = genCfg
	}

	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return ChatResponse{}, err
	}
	base := strings.TrimRight(ep.BaseURL, "/")
	endpointURL := fmt.Sprintf("%s/models/%s:generateContent", base, url.PathEscape(req.Model))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(raw))
	if err != nil {
		return ChatResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		httpReq.Header.Set("x-goog-api-key", apiKey)
	}

	t0 := time.Now()
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return ChatResponse{}, fmt.Errorf("google_genai %s failed: %w", ep.ID, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return ChatResponse{}, err
	}
	latencyMS := time.Since(t0).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResponse{}, fmt.Errorf("google_genai %s HTTP %d: %s", ep.ID, resp.StatusCode, truncateErrBody(respBytes))
	}

	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int64 `json:"promptTokenCount"`
			CandidatesTokenCount int64 `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return ChatResponse{}, err
	}
	var out strings.Builder
	if len(parsed.Candidates) > 0 {
		for _, p := range parsed.Candidates[0].Content.Parts {
			out.WriteString(p.Text)
		}
	}
	return ChatResponse{
		Model:        req.Model,
		Content:      out.String(),
		InputTokens:  parsed.UsageMetadata.PromptTokenCount,
		OutputTokens: parsed.UsageMetadata.CandidatesTokenCount,
		CostMicroUSD: parsed.UsageMetadata.PromptTokenCount*2 + parsed.UsageMetadata.CandidatesTokenCount*10,
		LatencyMS:    latencyMS,
	}, nil
}
