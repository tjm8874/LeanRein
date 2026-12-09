// Package config parses LeanRein's 4-field Self-Documented JSON schema and
// enforces Owner Ceiling monotonic projection (LeanRein.ConfigSchema).
package config

import (
	"encoding/json"
	"fmt"
	"os"

	leanrein "github.com/tjm8874/LeanRein"
)

type InferenceEgress string

const (
	InferenceLoopbackOnly   InferenceEgress = "loopback_only"
	InferenceTrustedLANOnly InferenceEgress = "trusted_lan_only"
	InferenceCloudAllowed   InferenceEgress = "cloud_allowed"
)

func ParseInferenceEgress(raw string) (InferenceEgress, error) {
	switch InferenceEgress(raw) {
	case InferenceLoopbackOnly, InferenceTrustedLANOnly, InferenceCloudAllowed:
		return InferenceEgress(raw), nil
	default:
		return "", fmt.Errorf("invalid inference_egress %q (expected loopback_only|trusted_lan_only|cloud_allowed)", raw)
	}
}

func (e InferenceEgress) Rank() int {
	switch e {
	case InferenceLoopbackOnly:
		return 0
	case InferenceTrustedLANOnly:
		return 1
	case InferenceCloudAllowed:
		return 2
	default:
		return -1
	}
}

type ChannelEgress string

const (
	ChannelNone        ChannelEgress = "none"
	ChannelAllowlisted ChannelEgress = "allowlisted"
	ChannelStandard    ChannelEgress = "standard"
)

func ParseChannelEgress(raw string) (ChannelEgress, error) {
	switch ChannelEgress(raw) {
	case ChannelNone, ChannelAllowlisted, ChannelStandard:
		return ChannelEgress(raw), nil
	default:
		return "", fmt.Errorf("invalid channel_connector_egress %q (expected none|allowlisted|standard)", raw)
	}
}

// CanDispatchExternalCloud mirrors `LeanRein.CapabilityRouter.canDispatchPeer` for externalCloud (#23).
func CanDispatchExternalCloud(inf InferenceEgress, ch ChannelEgress, connectorEnabled, allConsented bool) bool {
	if _, err := ParseInferenceEgress(string(inf)); err != nil {
		return false
	}
	if _, err := ParseChannelEgress(string(ch)); err != nil {
		return false
	}
	return connectorEnabled && allConsented && inf == InferenceCloudAllowed && ch != ChannelNone
}

func (e ChannelEgress) Rank() int {
	switch e {
	case ChannelNone:
		return 0
	case ChannelAllowlisted:
		return 1
	case ChannelStandard:
		return 2
	default:
		return -1
	}
}

type EffectiveSecurity struct {
	InferenceEgress     InferenceEgress `json:"inference_egress"`
	ChannelEgress       ChannelEgress   `json:"channel_connector_egress"`
	DailyBudgetMicroUSD int64           `json:"daily_cloud_budget_micro_usd"`
}

// ResolveEffective projects a requested security posture onto the Owner Ceiling.
// Mirrors Lean theorems LeanRein.ConfigSchema.ceiling_monotone & ceiling_idempotent.
func ResolveEffective(ceiling, requested EffectiveSecurity) EffectiveSecurity {
	inf := ceiling.InferenceEgress
	if requested.InferenceEgress.Rank() >= 0 && requested.InferenceEgress.Rank() < inf.Rank() {
		inf = requested.InferenceEgress
	}
	ch := ceiling.ChannelEgress
	if requested.ChannelEgress.Rank() >= 0 && requested.ChannelEgress.Rank() < ch.Rank() {
		ch = requested.ChannelEgress
	}
	bud := ceiling.DailyBudgetMicroUSD
	if requested.DailyBudgetMicroUSD >= 0 && requested.DailyBudgetMicroUSD < bud {
		bud = requested.DailyBudgetMicroUSD
	}
	return EffectiveSecurity{
		InferenceEgress:     inf,
		ChannelEgress:       ch,
		DailyBudgetMicroUSD: bud,
	}
}

// Leaf represents a 4-field Self-Documented JSON configuration entry.
type Leaf[T any] struct {
	Description string `json:"Description"`
	Range       string `json:"Range"`
	Default     T      `json:"Default"`
	Setting     T      `json:"Setting"`
}

type Config struct {
	SchemaVersion string `json:"schema_version"`
	Server        struct {
		DeploymentMode    Leaf[string] `json:"deployment_mode"`
		BindAddr          Leaf[string] `json:"bind_addr"`
		InternalAdminAddr Leaf[string] `json:"internal_admin_addr"`
		AllowedOrigins    Leaf[string] `json:"allowed_origins"`
		TrustedLANCIDRs   Leaf[string] `json:"trusted_lan_cidrs"`
	} `json:"server"`
	Security struct {
		MaxInferenceEgress       Leaf[string] `json:"max_inference_egress"`
		MaxChannelConnectorEgr   Leaf[string] `json:"max_channel_connector_egress"`
		DailyCloudBudgetMicroUSD Leaf[int64]  `json:"daily_cloud_budget_micro_usd"`
	} `json:"security"`
	EgressProxy struct {
		AllowedDomains      Leaf[string] `json:"allowed_domains"`
		UnknownDomainAction Leaf[string] `json:"unknown_domain_action"`
	} `json:"egress_proxy"`
	Routing struct {
		ProbeDialTimeoutMS       Leaf[int64] `json:"probe_dial_timeout_ms"`
		PrefillTTFTTimeoutMS     Leaf[int64] `json:"prefill_ttft_timeout_ms"`
		MinDecisionConfBps       Leaf[int64] `json:"min_decision_conf_bps"`
		MinOutputQualityBps      Leaf[int64] `json:"min_output_quality_bps"`
		ReservedInteractiveSlots Leaf[int64] `json:"reserved_interactive_slots"`
	} `json:"routing"`
	CollabAndFactory struct {
		MaxCollabHops              Leaf[int64] `json:"max_collab_hops"`
		DefaultChainBudgetMicroUSD Leaf[int64] `json:"default_chain_budget_micro_usd"`
		MaxAutoIssuesPerDay        Leaf[int64] `json:"max_auto_issues_per_day"`
		HeartbeatIntervalSec       Leaf[int64] `json:"heartbeat_interval_sec"`
		LoopWindowSize             Leaf[int64] `json:"loop_window_size"`
		LoopRepeatThreshold        Leaf[int64] `json:"loop_repeat_threshold"`
		StallWindowSteps           Leaf[int64] `json:"stall_window_steps"`
	} `json:"collab_and_factory"`
	Extensions map[string]any `json:"extensions"`
}

func LoadDefault() (*Config, error) {
	return Parse(leanrein.DefaultConfigJSON)
}

func LoadFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

func Parse(raw []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) OwnerCeiling() EffectiveSecurity {
	return EffectiveSecurity{
		InferenceEgress:     InferenceEgress(c.Security.MaxInferenceEgress.Setting),
		ChannelEgress:       ChannelEgress(c.Security.MaxChannelConnectorEgr.Setting),
		DailyBudgetMicroUSD: c.Security.DailyCloudBudgetMicroUSD.Setting,
	}
}

func (c *Config) Validate() error {
	if InferenceEgress(c.Security.MaxInferenceEgress.Setting).Rank() < 0 {
		return fmt.Errorf("invalid security.max_inference_egress: %q", c.Security.MaxInferenceEgress.Setting)
	}
	if ChannelEgress(c.Security.MaxChannelConnectorEgr.Setting).Rank() < 0 {
		return fmt.Errorf("invalid security.max_channel_connector_egress: %q", c.Security.MaxChannelConnectorEgr.Setting)
	}
	if c.Security.DailyCloudBudgetMicroUSD.Setting < 0 || c.Security.DailyCloudBudgetMicroUSD.Setting > 1_000_000_000 {
		return fmt.Errorf("security.daily_cloud_budget_micro_usd out of range: %d", c.Security.DailyCloudBudgetMicroUSD.Setting)
	}
	if c.CollabAndFactory.MaxCollabHops.Setting < 1 || c.CollabAndFactory.MaxCollabHops.Setting > 10 {
		return fmt.Errorf("collab_and_factory.max_collab_hops out of range: %d", c.CollabAndFactory.MaxCollabHops.Setting)
	}
	if c.CollabAndFactory.StallWindowSteps.Setting < 3 || c.CollabAndFactory.StallWindowSteps.Setting > 30 {
		return fmt.Errorf("collab_and_factory.stall_window_steps out of range: %d", c.CollabAndFactory.StallWindowSteps.Setting)
	}
	return nil
}
