package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// validateToolArgsRaw validates a JSON object string and returns json.RawMessage without float64 rounding (#87).
func validateToolArgsRaw(raw string) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return json.RawMessage("{}"), nil
	}
	if !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
		return nil, fmt.Errorf("%w: tool call arguments must be a valid JSON object", ErrPreSend)
	}
	return json.RawMessage(trimmed), nil
}

func (c *Client) chatAnthropic(ctx context.Context, ep Endpoint, apiKey string, req ChatRequest) (ChatResponse, error) {
	var sysParts []string
	var msgs []any
	for _, m := range req.Messages {
		if m.Role == "system" {
			sysParts = append(sysParts, m.Content)
		} else if m.Role == "tool" {
			msgs = append(msgs, map[string]any{
				"role":    "user",
				"content": []map[string]any{{"type": "tool_result", "tool_use_id": m.ToolCallID, "content": m.Content}},
			})
		} else if m.Role == "assistant" && len(m.ToolCalls) > 0 {
			var blocks []map[string]any
			if m.Content != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				rawArgs, rErr := validateToolArgsRaw(tc.CanonicalArgsJSON)
				if rErr != nil {
					return ChatResponse{}, rErr
				}
				blocks = append(blocks, map[string]any{"type": "tool_use", "id": tc.ID, "name": tc.Name, "input": rawArgs})
			}
			msgs = append(msgs, map[string]any{"role": "assistant", "content": blocks})
		} else {
			msgs = append(msgs, map[string]any{"role": m.Role, "content": m.Content})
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
		sysTxt := strings.Join(sysParts, "\n\n")
		if req.CachePrefix {
			bodyMap["system"] = []map[string]any{{"type": "text", "text": sysTxt, "cache_control": map[string]string{"type": "ephemeral"}}}
		} else {
			bodyMap["system"] = sysTxt
		}
	}
	if len(req.Tools) > 0 {
		var toolsArr []map[string]any
		for _, td := range req.Tools {
			toolsArr = append(toolsArr, map[string]any{"name": td.Name, "description": td.Description, "input_schema": td.Parameters})
		}
		bodyMap["tools"] = toolsArr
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
		if isPreSendDialError(err) {
			return ChatResponse{}, fmt.Errorf("%w: anthropic_messages %s dial failed: %v", ErrPreSend, ep.ID, err)
		}
		return ChatResponse{}, fmt.Errorf("anthropic_messages %s failed: %w", ep.ID, err)
	}
	defer resp.Body.Close()
	respBytes, err := readChatBody(resp.Body)
	if err != nil {
		return ChatResponse{}, err
	}
	latencyMS := time.Since(t0).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResponse{}, fmt.Errorf("anthropic_messages %s HTTP %d: %s", ep.ID, resp.StatusCode, truncateErrBody(respBytes))
	}

	var parsed struct {
		StopReason string `json:"stop_reason"`
		Model      string `json:"model"`
		Content    []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		Usage struct {
			InputTokens              int64 `json:"input_tokens"`
			OutputTokens             int64 `json:"output_tokens"`
			CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return ChatResponse{}, err
	}
	if req.RequireComplete && (parsed.StopReason == "max_tokens" || parsed.StopReason == "refusal") {
		return ChatResponse{}, ErrIncompleteResponse
	}
	// (#37) Anthropic total input = input_tokens + cache_creation + cache_read
	if parsed.Usage.InputTokens < 0 || parsed.Usage.OutputTokens < 0 || parsed.Usage.CacheCreationInputTokens < 0 || parsed.Usage.CacheReadInputTokens < 0 {
		return ChatResponse{}, fmt.Errorf("anthropic_messages %s negative usage tokens", ep.ID)
	}
	totalIn := parsed.Usage.InputTokens + parsed.Usage.CacheCreationInputTokens + parsed.Usage.CacheReadInputTokens
	var out strings.Builder
	var tcs []ToolCall
	for _, blk := range parsed.Content {
		if blk.Type == "text" {
			out.WriteString(blk.Text)
		} else if blk.Type == "tool_use" {
			args := string(blk.Input)
			tcs = append(tcs, ToolCall{ID: blk.ID, Name: blk.Name, CanonicalArgsJSON: args, CanonicalArgsHash: HashToolArgs(args)})
		}
	}
	return ChatResponse{
		Model:               parsed.Model,
		Content:             out.String(),
		ToolCalls:           tcs,
		InputTokens:         totalIn,
		OutputTokens:        parsed.Usage.OutputTokens,
		CacheReadTokens:     parsed.Usage.CacheReadInputTokens,
		CacheCreationTokens: parsed.Usage.CacheCreationInputTokens,
		CostMicroUSD:        totalIn*3 + parsed.Usage.OutputTokens*15,
		LatencyMS:           latencyMS,
	}, nil
}

func (c *Client) chatGoogleGenAI(ctx context.Context, ep Endpoint, apiKey string, req ChatRequest) (ChatResponse, error) {
	type part struct {
		Text             string         `json:"text,omitempty"`
		ThoughtSignature string         `json:"thoughtSignature,omitempty"`
		FunctionCall     map[string]any `json:"functionCall,omitempty"`
		FunctionResponse map[string]any `json:"functionResponse,omitempty"`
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
			var parts []part
			if m.Content != "" {
				parts = append(parts, part{Text: m.Content})
			}
			for _, tc := range m.ToolCalls {
				rawArgs, rErr := validateToolArgsRaw(tc.CanonicalArgsJSON)
				if rErr != nil {
					return ChatResponse{}, rErr
				}
				parts = append(parts, part{
					ThoughtSignature: tc.ThoughtSignature,
					FunctionCall:     map[string]any{"name": tc.Name, "args": rawArgs},
				})
			}
			if len(parts) == 0 {
				parts = []part{{Text: ""}}
			}
			contents = append(contents, content{Role: "model", Parts: parts})
		case "tool":
			fn := m.ToolName
			if fn == "" {
				fn = m.ToolCallID
			}
			fp := part{FunctionResponse: map[string]any{"name": fn, "response": map[string]any{"result": m.Content}}}
			// (#98-1) Coalesce consecutive tool responses into a single user content turn for parallel functionCalls
			if len(contents) > 0 && contents[len(contents)-1].Role == "user" &&
				len(contents[len(contents)-1].Parts) > 0 && contents[len(contents)-1].Parts[0].FunctionResponse != nil {
				contents[len(contents)-1].Parts = append(contents[len(contents)-1].Parts, fp)
			} else {
				contents = append(contents, content{Role: "user", Parts: []part{fp}})
			}
		default:
			contents = append(contents, content{Role: "user", Parts: []part{{Text: m.Content}}})
		}
	}
	bodyMap := map[string]any{"contents": contents}
	if len(sysParts) > 0 {
		bodyMap["systemInstruction"] = map[string]any{"parts": sysParts}
	}
	if len(req.Tools) > 0 {
		var decls []map[string]any
		for _, td := range req.Tools {
			decls = append(decls, map[string]any{"name": td.Name, "description": td.Description, "parameters": td.Parameters})
		}
		bodyMap["tools"] = []map[string]any{{"functionDeclarations": decls}}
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
		// (#115) Only dial/DNS errors are guaranteed pre-send; post-connect timeouts settle as dispatched_unknown.
		if isPreSendDialError(err) {
			return ChatResponse{}, fmt.Errorf("%w: google_genai %s dial failed: %v", ErrPreSend, ep.ID, err)
		}
		return ChatResponse{}, fmt.Errorf("google_genai %s failed: %w", ep.ID, err)
	}
	defer resp.Body.Close()
	respBytes, err := readChatBody(resp.Body)
	if err != nil {
		return ChatResponse{}, err
	}
	latencyMS := time.Since(t0).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResponse{}, fmt.Errorf("google_genai %s HTTP %d: %s", ep.ID, resp.StatusCode, truncateErrBody(respBytes))
	}

	var parsed struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text             string `json:"text"`
					ThoughtSignature string `json:"thoughtSignature"`
					FunctionCall     *struct {
						Name string          `json:"name"`
						Args json.RawMessage `json:"args"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount        int64 `json:"promptTokenCount"`
			CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
			CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return ChatResponse{}, err
	}
	if req.RequireComplete && (len(parsed.Candidates) == 0 || parsed.Candidates[0].FinishReason == "MAX_TOKENS" || parsed.Candidates[0].FinishReason == "SAFETY") {
		return ChatResponse{}, ErrIncompleteResponse
	}
	if parsed.UsageMetadata.PromptTokenCount < 0 || parsed.UsageMetadata.CandidatesTokenCount < 0 ||
		parsed.UsageMetadata.CachedContentTokenCount < 0 || parsed.UsageMetadata.CachedContentTokenCount > parsed.UsageMetadata.PromptTokenCount {
		return ChatResponse{}, fmt.Errorf("google_genai %s inconsistent usage tokens", ep.ID)
	}
	var out strings.Builder
	var tcs []ToolCall
	if len(parsed.Candidates) > 0 {
		for idx, p := range parsed.Candidates[0].Content.Parts {
			out.WriteString(p.Text)
			if p.FunctionCall != nil {
				args := string(p.FunctionCall.Args)
				tcs = append(tcs, ToolCall{
					ID:                fmt.Sprintf("gcall-%d", idx),
					Name:              p.FunctionCall.Name,
					CanonicalArgsJSON: args,
					CanonicalArgsHash: HashToolArgs(args),
					ThoughtSignature:  p.ThoughtSignature,
				})
			}
		}
	}
	return ChatResponse{
		Model:           req.Model,
		Content:         out.String(),
		ToolCalls:       tcs,
		InputTokens:     parsed.UsageMetadata.PromptTokenCount,
		OutputTokens:    parsed.UsageMetadata.CandidatesTokenCount,
		CacheReadTokens: parsed.UsageMetadata.CachedContentTokenCount,
		CostMicroUSD:    parsed.UsageMetadata.PromptTokenCount*2 + parsed.UsageMetadata.CandidatesTokenCount*10,
		LatencyMS:       latencyMS,
	}, nil
}
