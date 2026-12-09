# LeanRein Multi-LLM Control Plane (Antigravity Plugin)

Integrates **LeanRein** (`v0.9.5`) — the formally verified pure-Go multi-LLM control plane — directly into Antigravity as a unified plugin (MCP Broker + `leanrein` orchestration skill).

## Included Components

- **MCP Server (`broker`)**: Spawns `leanrein mcp-serve --project default` over Stdio (`~/.local/share/leanrein/hub.db`), exposing 6 tools:
  - `list_models_and_quota`
  - `consult_peer` (`auto` via `Jev` `:8081`, `local-qwen4` `:8082`, `grok`, `gpt`, `claude`, `gemini`)
  - `run_cross_family_review` (parallel blind quorum across distinct model families)
  - `start_scheduled_task`, `get_run_status`, `collect_run_result`
- **Skill (`leanrein`)**: Guides Antigravity agents on multi-LLM peer routing, blind review quorums, and untrusted peer output verification.

## Source Repository

- https://github.com/tjm8874/LeanRein
