package mcp

import (
	"context"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/policy"
)

func identity(ctx context.Context, req *sdkmcp.CallToolRequest) string {
	if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil {
		return req.Extra.TokenInfo.UserID
	}
	caller, _ := ctx.Value(stdioPrincipal{}).(string)
	return caller
}

func (b *Broker) admit(ctx context.Context, req *sdkmcp.CallToolRequest, tool string, input any) *sdkmcp.CallToolResult {
	caller := identity(ctx, req)
	writes, bounded, bound := true, true, caller != ""
	var id string
	switch v := input.(type) {
	case ConsultPeerArgs:
		id = v.RunID
		bounded = v.MaxTokens == nil || *v.MaxTokens >= 1 && *v.MaxTokens <= policy.MCPMaxTokens
		peer, known := b.Peers[v.Peer]
		bound = bound && tool == "consult_peer" && (!known || peer.Endpoint.TrustZone == "loopback" || id != "")
	case CrossFamilyReviewArgs:
		bound = bound && tool == "run_cross_family_review"
	case EmptyArgs:
		writes = false
		bound = bound && tool == "list_models_and_quota"
	case StartScheduledTaskArgs:
		bound = bound && tool == "start_scheduled_task"
		raw, depth, err := canonicalParams(v.Params)
		bounded = err == nil && len(raw) <= policy.MCPMaxBytes && depth <= policy.MCPMaxDepth
	case RunIDArgs:
		writes = false
		id = v.RunID
		bound = bound && id != "" && (tool == "get_run_status" || tool == "collect_run_result" && caller == v.PrincipalID)
	default:
		return errorResult("403 Forbidden: unknown tool")
	}
	if !b.Store.AdmitTool(ctx, b.ProjectID, caller, tool, id, writes, bounded, bound) {
		if tool == "consult_peer" {
			return errorResult("403 Forbidden: invalid consult authority, run_id, egress binding or limit")
		}
		return errorResult("403 Forbidden: tool requires valid project authority, binding and limits")
	}
	return nil
}
