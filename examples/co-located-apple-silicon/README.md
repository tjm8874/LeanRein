# Sample: Co-Located Local Inference on Apple Silicon (Tier B: 128 GB Unified Memory)

`LeanRein` itself does not bundle an inference engine — its core connects to any local or remote runtime over the `openai_compat` HTTP/SSE wire dialect (`127.0.0.1` `loopback` or `trusted_lan`).

This directory provides a **GUI-less reference sample** for running a **Dual-Resident** local stack on the **same Apple Silicon Mac (e.g., M-series Max/Ultra 128 GB)** as `LeanRein`:

| Role | Loopback Endpoint | Headless Runtime | Default Model (`~/.local/share/leanrein/models/`) | Measured on M5 Max 128 GB |
| :--- | :--- | :--- | :--- | :--- |
| **System-1 Decision (`Jev`)** | `http://127.0.0.1:8081/v1` | `llama-server` (`llama.cpp` Metal) | `unsloth/Qwen3.5-4B-GGUF` (`Qwen3.5-4B-Q8_0.gguf`, 8-bit) | **`~68 ms`** (`top_logprobs=5`, deterministic `seed`) |
| **Primary Coding Worker** | `http://127.0.0.1:8082/v1` | `omlx serve --headless` (Metal custom kernels) | `mlx-community/Qwen4-35B-A3B-oQ4e-mtp` (pinned + Lightning MTP + 16 GB RAM / 50 GB SSD KV cache) | **`~232 tok/s`** (220 tokens in `0.95 s`) |

## Usage / 使い方

`LeanRein` と同一の Mac 機体上で、GUI アプリを常駐させずに `launchd` ユーザーサービスとして 2 モデルを同時常駐・検証するサンプルスクリプトです：

```bash
# Start both headless engines / 両ヘッドレスエンジンの起動
bash examples/co-located-apple-silicon/local_llms.sh start

# Check PID, RSS memory, and HTTP health / 稼働状態とメモリ確認
bash examples/co-located-apple-silicon/local_llms.sh status

# Run live Jev logprobs + Qwen4-35B-A3B Lightning MTP smoke test / 実機疎通・速度確認
bash examples/co-located-apple-silicon/local_llms.sh smoke

# Stop both services cleanly / 停止
bash examples/co-located-apple-silicon/local_llms.sh stop
```
