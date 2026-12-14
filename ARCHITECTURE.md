# LeanRein アーキテクチャ設計書（純Goモノリシック・マルチLLM統制ハーネス）

> **Product**: **LeanRein**（CLI: `leanrein` ／ 状態ディレクトリ: `.leanrein/` ／ `LeanSonic` 形式検証ファミリー）  
> **Version**: **v0.9.5**（Phase 0 初期検証済み凍結版：Lean 4 全23定理機械証明完了・`db/schema.sql` 分離スリム化・日英4文書完全同期）  
> **Date**: 2026-12-08  
> **Documents**: [トップページ (`README.ja.md`)](README.ja.md) ｜ [Top (`README.md`)](README.md) ｜ **日本語 Markdown (`ARCHITECTURE.md`)** ｜ [日本語 HTML (`ARCHITECTURE.html`)](ARCHITECTURE.html) ｜ [English Markdown (`ARCHITECTURE.en.md`)](ARCHITECTURE.en.md) ｜ [English HTML (`ARCHITECTURE.en.html`)](ARCHITECTURE.en.html)  
> **Executable SSOT**: [spec/LeanRein.lean](spec/LeanRein.lean)（Lean 4.36.0 全7モジュール・23定理、`0 sorry`）｜ [db/schema.sql](db/schema.sql)（通常表51＋FTS仮想表2［`sqlite_master` 計61］・全48トリガ）｜ [config/default.leanrein.json](config/default.leanrein.json)（Lean SSOT 直接生成22設定葉）｜ [scripts/check_all_gates.sh](scripts/check_all_gates.sh)  
> **Target Runtime**: Go 単一静的バイナリ（`CGO_ENABLED=0`: `darwin/arm64`, `windows/arm64`, `windows/amd64`, `linux/arm64`, `linux/amd64` 全5 Tier-1対応 ／ Tier E Cloudflare Computer は Phase 5 独立リリースゲート）

---

## 1. 背景・戦略的位置づけ・ユーザー階層とリリースゲート方針

### 1.1 本設計の戦略的位置づけ（統制層としての堀）と2大解放

既存のローカルLLM／エージェント・ハーネスは **① ソース・バイナリの肥大化、② 多言語混在による構造複雑化、③ デスクトップとモバイルの乖離、④ 単一ベンダー／単一モデル系列へのロックイン** という4つの課題を抱えている。単純な ReAct ループや文脈圧縮などの内側ループ機能はモデル自身や中立標準（AAIF `Open Responses` / `MCP` / `A2A` / `ACP`）へ急速にコモディティ化していくため、**`LeanRein` の中核価値（長期的な堀）は単一静的バイナリ（手書き Go コア `<= 15,000` 行・`<= 30 MB`、§8.2）と Lean 4 ＋ SQLite カーネル制約で強制する「主権型マルチベンダー統制・封じ込め・監査層（Sovereign Multi-LLM Control Plane）」にある**：

1. **封じ込めの3点セット**：OSサンドボックス、ドメイン検証 Egress プロキシ、サンドボックス内資格情報ゼロの Gate 0 保護 SCM プロキシ（§4.2, §11.5–11.6）。
2. **Lean 4 形式証明と SQLite トリガで強制する不変条件**：プロンプトのお願いではなく [spec/LeanRein.lean](spec/LeanRein.lean) の23定理・[db/schema.sql](db/schema.sql) の複合FK／全48トリガ・`Gates 0–5` で守る `approvals`・`release_ledgers`・`defect_gate_ledger`・Step単位巻き戻し `step_snapshots`。
3. **異種モデル系列による盲検独立査読（Cross-Family Blind Review）**：特定ベンダーの一次ハーネスでは構造的に提供しにくい、モデル系列を跨いだ仕様・PR の盲検並列監査（`collab_rounds`、§12.4）。
4. **ローカル主権と大手API・公認外部ハーネス ACP の統合配車**：手元 GPU 機（Tier A〜D）、大手 API＋OpenRouter、および無改変公式ハーネス ACP 呼び出し（`official_harness_acp`、§12.1）を6階層予算とサブスク枠台帳（`plan_quota_windows`）の下で束ねる。

この統制基盤により、ユーザーに以下の**2つの決定的な自由**をもたらす：
- **解放①「携帯端末1つだけ持ち歩けばいい — ここ1箇所に繋がれば自分の全資産を自在に統御できる（Zero-Credential Edge Device → Single Sovereign Hub）」**：
  - 携帯端末側にはベンダー API キー・リポジトリ・秘密記憶を一切置かず（**ハブ側一括保管・端末側は自身の端末署名鍵のみ保持**）、`LeanRein` ハブ1箇所に接続するだけで、自宅 100B ローカル GPU・全 Git リポジトリ・自動化工場・異種AIチーム・個人記憶のすべてを指揮できる。紛失時は `/api/v1/devices` で即時失効させるだけで漏洩資産ゼロとなる。
  - **生体署名保証の厳格区分**：高リスク操作（`>= 7500 bps`）の単体承認を許す **`hardware_biometric` は、コアが発行した1回限りの `approval_challenges` に対して W3C WebAuthn（UV検証済）または端末秘密鍵署名を直接検証できる端末（FaceID/TouchID スマホ、Passkey対応端末、直接署名対応生体ウェアラブル、FIDO2キー）に限定**する（`LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge`）。Muse Charm のように指紋センサーを備えていても第三者連携がベンダークラウド（Muse Connector OAuth 等）経由となり端末鍵署名 API が未公開の端末は、直接署名 API 公開まで **`session_token` 相当（`< 7500` 標準操作・トリアージまで単体実行、高リスク承認時はスマホへ WebAuthn 1タップ通知を転送、ベンダークラウド経由時は `channel_connector_egress` 計上・`loopback_only` 案件では遮断）** として誠実に扱う。
- **解放②「一次ハーネスのモデル制約（2026-12時点の Antigravity＝Gemini/Claude限定等）を『完全統制下』で突破する双方向マルチLLM MCPブローカー」**：
  - `LeanRein` を既存 IDE（Antigravity / Claude Code / Codex 等）に MCP サーバー（`leanrein mcp-serve --project <id>` / `POST /api/v1/mcp`）として登録すれば、**同じ SQLite の2軸 Egress トリガ・発言者同意・`.env`/`secrets/**` 除外・6階層予算・固定名簿盲検査読（`collab_rounds`）の統制を通した上で**、Grok・GPT/Astra・OpenRouter（200+モデル）・自宅ローカル 100B LLM（`LeanSonic` 等）への相談（`consult_peer`）と異種並列査読（`run_cross_family_review`）を安全に呼び出せる（§12.7）。

#### リリース優先順位とカタログ外部化
- **v1 コア出荷クリティカルパス（Phase 0〜3）**：単一主権ハブ＋WebAuthn端末ペアリング/1回限りチャレンジ承認＋統制付きマルチLLM MCPブローカー＋封じ込め＋台帳＋PWAに集中する。`owner_playbooks` 音声合言葉（DDLガード済み既定無効、v1.x）、WebRTC 極限低遅延 SLO（Phase 4）、Tier E クラウド VM（Phase 5 独立ゲート、§7.2）は v1 出荷をブロックしない。共通の約束は **「一度 `202 Accepted` と応答した依頼は安定した照会先 `GET /api/v1/runs/{run_id}` を持ち、二重実行せず追跡できること」**。
- **カタログと早期警戒指標（R1〜R7）の分離**：モデルID・`model_family`・単価・出典URLおよび早期警戒指標（R1: API直接利用制限、R2: 一次ハーネス統制取り込み範囲、R3〜R6、R7: ウェアラブル端末ベンダークラウド審査・署名API開放有無）は `capability/catalog.json`（Gate 0 保護対象）で管理する。

### 1.2 5階層ユーザー・ピラミッド（Tier A〜E）

| 階層 | 代表的なハードウェア／実行環境（2026-12時点） | ユーザー像 | `LeanRein` の設計・ルーティング最適化 |
| :--- | :--- | :--- | :--- |
| **Tier A: ヘテロ／マルチGPUクラスタ層** | 大容量統合メモリ機（96〜512GB）＋ AIサーバ複数台 ＋ 個別GPU複数枚 | 自動工場フル稼働パワー層 | `trusted_lan` マルチノード統合配車（単一多GPU頂点機はノード数=1として包含）。クラウド課金ゼロ自走可。 |
| **Tier B: プロエンジニア単体完結層** | 128GB級 統合メモリ搭載機（`darwin/arm64` / `windows/arm64` 等） | エンジニア新標準層 | 100B級MoE と Decision用小規模LLM を `127.0.0.1` に同時常駐（`compute_domain` でメモリ帯域調停）。 |
| **Tier C: 高速ローカルワーカー主力層** | 12〜32GB コンシューマGPU 1枚＋Host RAM 32〜64GB＋NVMe SSD | 最大多数の主力ローカル層 | 数千tps Prefill・数百tps Decode（`LeanSonic` 等）。日常処理とクラウド枠95%逼迫時の退避先を担う。 |
| **Tier D: モバイル開発者ハイブリッド層** | 32GBノート（9B Decision常駐）＋ Tailscale/ZeroTier ＋ Cloud/ACP ＋ スマホ | 移動・自宅・スマホ横断層 | 手元9Bで即応しつつ、接続死活 `200ms` ブレーカで自宅GPU／Cloudへ無停止切替。 |
| **Tier E: エッジ常駐「My Own Agent」層** | Cloudflare Computer (Firecracker VM + DO SQLite + R2)［Phase 5］ | スマホ中心層・24h窓口 | DO SQLite 先行耐久受付＋`writer_epoch` 副作用フェンシング（§7.2 独立検収）。 |

### 1.3 Go先例28件調査・外部SDKゼロ3プロトコル直実装と Clean-Room 境界

- **用語定義（Jev / System 1 Decider）**：「**Jev**」とは自由文生成を行わず状態と選択肢／ルーブリックを入力として型付き判定（`Choice` / `Score` / `Yes-No`）と較正済み確信度をミリ秒単位で返す System 1 判定器を指す。
- **純Go単一バイナリの優位性**：TS/Bun＋Tauri 系（約200MB級）に対し純 Go 単一バイナリは数MB・起動数十msで配布でき、調査した全28件の Go エージェント実装中に「OSサンドボックス＋ドメインEgressプロキシ＋SCM資格情報ゼロ隔離」を備えた実装は存在しないため、封じ込めと `Gates 0–5` が明確な差別化軸となる。
- **`fantasy` 非採用と3ワイヤープロトコル直実装**：`charmbracelet/fantasy` は画像・音声・PDFに未対応かつ不要なクラウドSDK間接依存を抱えるため採用しない。外部 LLM SDK 依存 **ゼロ（`0`個）** の標準 `net/http` 上で **3系統（約1,000行）のネイティブワイヤープロトコル**（① **`openai_compat`**：OpenAI・xAI Grok・**OpenRouter［200+モデル］**・DeepSeek・全ローカルエンジン・AAIF `Open Responses`、② **`anthropic_messages`**：Claude ネイティブ、③ **`google_genai`**：Gemini ネイティブ）のみを直接実装する（§11.3）。
- **厳選採用する純Go部品**：① 純Go SQLite は **`modernc.org/sqlite`（v1.64+、BSD-3-Clause）** 既定＋**`ncruces/go-sqlite3`（v0.38+、MIT；接続前に `github.com/ncruces/go-sqlite3/ext/fts5` の `sqlite3.AutoExtension(fts5.Register)` 登録必須・非推奨 `embed` 不使用）** 予備（CGO `mattn/go-sqlite3` 禁止）、② 公式 **`github.com/modelcontextprotocol/go-sdk`**、③ `DeterminismEnv`、④ 純Go WASM **`wazero`（Apache-2.0）**。
- **Clean-Room 厳格境界**：`charmbracelet/crush`（`FSL-1.1-MIT`）および `hashicorp/go-plugin`（`MPL-2.0`）はソース閲覧・流用・依存を一切禁止し、参照した公開仕様・論文・MIT/Apache-2.0 実装の版と参照日を `CREDITS.md` に記録する。

---

## 2. v1 凍結の「5大コア契約」

### 契約1：時点確定セッション分岐・プロジェクト境界複合FK・音声/動画分離
- **Taintラベル付き `ContentPart[]`**：`kind`（`text` / `artifact_ref` / `transcript` / `citation` / `voice_event`）、必須 `fallback_text`、必須信頼区分 **`trust`（`owner` | `principal` | `untrusted`、既定 `untrusted`）** を持つ。
- **時点確定分岐と3重複合FK**：全 DB 接続オープン時に `PRAGMA foreign_keys == 1` を必須検証する。`session_artifact_refs` は `(session_id, project_id)`・`(artifact_id, project_id)`・`(session_id, first_event_id)` の複合FKで別プロジェクト参照を物理拒否し、分岐時は `forked_at_event_id` 以下の確定イベントのみ可視とする（`LeanRein.SessionRun.fork_point_in_time_isolated`）。
- **音声・動画分離**：生音声は WebRTC / Voice WS 専用とし SSE から排除。`interrupt` は `(run_id, utterance_id)` 限定で他 `Run` に非干渉。

### 契約2：会話空間（DM vs 共有チャネル）の削除権限・Bot 3層識別・外部Gateway往復契約
- **`personal_dm` vs `shared_channel`**：個人DMは本人が削除可能。共有チャネル全体の削除は `owner / admin` 限定。共有チャネル応答には個人DMや `USER.md` を自動参照しない。
- **3層分離**：`channel_id × external_thread_id × sender` で分離し、受信時・承認時の双方で現役ロールを再照合する。外部 Channel Gateway は双方向 HMAC-SHA256 署名（`timestamp + "." + raw_body`）を強制する。

### 契約3：会話削除／権限剥奪／Egress変更と Outbox（`external_effects`）の原子的順序決定
- `external_effects` は必須FK `project_id`、`target_kind`、`durable_payload_json`、単一勝者リース `lease_owner`、`effect_artifact_holds` を持つ。
- Egress 降格（`project_egress_downgrade_evicts_external`）や発言者の外部AI同意撤回（`consent_revocation_cancels_prepared_peer_dispatch`）が送信開始より先に確定した場合、SQLite トリガが未送信 `prepared` 行を同一Txで `canceled_before_dispatch` へ遷移させ本文を `NULL` 消去する（`LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel`）。

### 契約4：4主体分離・2軸Egress＋ドメイン/Gate0プロキシ・6階層予算＋サブスクプラン枠台帳
- **4主体分離**：`requester_principal_id`・`connector_id`・`approver_principal_id`・`billing_project_id` を独立記録。
- **2軸 Egress 強制**：推論・音声は `inference_egress`、Bot・Connectorは `channel_connector_egress`、汎用ツールは `min(inference, channel)`、外部クラウド `peer_dispatch` は `inference == 'cloud_allowed' ∧ channel != 'none'` を Lean 定理（`LeanRein.CapabilityRouter.egress_no_leak`）と SQLite トリガで二重強制する。
- **未精算予約合算の6階層予算とプラン枠退避**：`owner_daily >= project_daily >= automation_per_fire >= chain_max >= run_max >= step_max` の全階層で `spent + reserved <= cap` を強制し（`LeanRein.BudgetLedger.no_overspend`、`LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun`）、`plan_quota_windows` が `80%` で新規工場バッチ抑止、`95%` でチェックポイント退避する（`LeanRein.BudgetLedger.quota_evacuates_before_exhaustion`）。

### 契約5：異種AI自動協業（公認ACP含む）とプロジェクト境界保証付き抜粋共有
- **`transport × trust_zone` 拘束と公認ACP**：`vendor_api` / `a2a` / `official_harness_acp` は `external_cloud` に固定し `workspace_worktree` 編集を物理禁止する（`LeanRein.CapabilityRouter.transport_zone_sound`）。`official_harness_acp` は1人1垢人間 `owner_principal_id` 拘束・OAuthトークン非読取・相乗り禁止をトリガ強制する。
- **6大協業ガード**：① チェーンホップ／予算上限時の `waiting_human_checkpoint` 安全遷移（`LeanRein.AgentLoop.hop_limit_safe_checkpoint`）、② 肯定形 `NOT EXISTS` 人間現役ロール確認と1回限りチャレンジ消費、③ `lead_editor` 一致と交代時 `editor_epoch` 増加強制、④ `collab_rounds` 不変固定と `model_family` 偽装遮断（`LeanRein.ApprovalAcl.cross_family_quorum_sound`）、⑤ 5ターゲット検収＋公開後自動Yankの `release_ledgers`（`LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks`）、⑥ `(share_id, project_id)` 複合FK抜粋共有と削除時墓標スクラブ不可逆化（`LeanRein.SessionRun.share_same_project_and_frozen`, `LeanRein.SessionRun.tombstone_irreversible`）。

編集責任者には、そのスペースで `lead_editor` の役割を持つメンバーを指定します。コネクタがある場合はモデル系列も一致させます。任命（NULL → 担当者）、交代、解任（担当者 → NULL）では、整数の `editor_epoch` を1以上増やします。+2 も有効です。同じ担当者のまま、または未設定のままなら、同じ値かそれ以上を使えます。Lean の `SSOTIr.editorChecks` から Go の判定関数と SQLite の2つのトリガを生成します。

協業ラウンドを作るときは、責任者とモデル系列の両方をチェーンと照合します。コネクタに系列があれば、その系列を優先します。なければ、同じチェーンと責任者について `run_model_families` に記録された系列を使います。どちらも未登録ならチェーンとの一致だけを求めます。空文字は登録値として扱います。作成済みのラウンドは変更できないため、変更時は次の番号で新しいラウンドを作ります。Go の判定、SQLite のトリガー、照合用の期待値は Lean の `SSOTIr.roundRejected` から生成します。

起動時にチェーンの残高が台帳と食い違うときは、同じトランザクションで完了済みの予約元本を集計します。10万件に達した時点で、同じカーソルをもう1行だけ進めます。続きがあれば `truncated_unverifiable_history`、整数の上限を超えれば `overflow_unverifiable_history` と記録し、残高を維持します。10万件ちょうどで履歴が終われば、通常の補正条件で判定します。読み取りに失敗した場合は処理を中止します。

---

## 3. システム全体アーキテクチャと中核 Go モジュール構造

```text
┌───────────────────┐ ┌──────────────────────────┐ ┌──────────────────────┐ ┌─────────────────────────┐
│ CLI / SSH         │ │ Web / モバイル PWA       │ │ 生体認証端末・携帯機 │ │ 既存IDE(Antigravity等)  │
│ (Bearer・Origin無)│ │ (自律工場 / 協業 / 承認) │ │ (Zero-Secret生体署名)│ │ Bot GW / MCP (mcp-serve)│
└─────────┬─────────┘ └────────────┬─────────────┘ └──────────┬───────────┘ └────────────┬────────────┘
          └────────────────────────┴─────────────┬────────────┴──────────────────────────┘
                                                 ▼
                 LeanRein Public API v1 (/api/v1/*)  [※内部管理 /internal/v1/* は分離認可]
┌───────────────────────────────────────────────▼────────────────────────────────────────────────────┐
│                       LeanRein Core — Sovereign Multi-LLM Control Plane (Pure Go)                  │
│                                                                                                    │
│  [1. 入口・3層識別・AIピア/公認ACP認証・統一認可マトリクス層]                                      │
│   ・internal/api        : /status(心拍/脱落ツール/拒否ドメイン), /usage(+プラン枠), /rewind, /mcp  │
│   ・internal/channel    : channel_id×thread×sender 分離, 公式署名検証 + 双方向外部Gateway契約      │
│   ・internal/principal  : peer_connectors(transport×zone拘束/ACP), taint_class分離, risk_score認可 │
│                                                                                                    │
│  [2. 差し替え可能ループ・文脈検証・協業ラウンド固定・再開可能リリース工場層 (§11–§12)]             │
│   ・internal/run        : Stepループ(停滞検知/DeterminismEnv), step_snapshots巻戻し, collab_rounds │
│   ・internal/session    : Prefix順序固定, owner承認AGENTS.mdピン, 80%Compaction+DB事実照合, Fork   │
│   ・internal/topic      : ローカル自動トピック分割, (share_id,project_id)複合FK共有 & 墓標スクラブ │
│   ・internal/profile    : AgentProfile版FK, memory_quarantine + skill_quarantine (供給網静的検疫)  │
│   ・internal/automation : .leanrein/task.json, Gates 0-5, merge_policies/queue, 5資産release_ledger│
│                                                                                                    │
│  [3. 外部SDKゼロ・3ワイヤープロトコル直実装・能力配車・6階層予算＋プラン枠台帳層]                  │
│   ・internal/capability : net/http 3プロトコル(openai_compat[Grok/OpenRouter/Local]/anthropic/genai)│
│   ・internal/router     : Jev/Local Decider, 1枠時分割, プラン枠95%退避, 週次カナリア退行検知      │
│   ・internal/budget     : 6階層(spent+reserved合算) + dry_estimate(p50/p90) + plan_quota_windows   │
│                                                                                                    │
│  [4. 設定・複合FK Artifact・Gate0保護SCM/Egressプロキシ・純Go SQLite単一Writer層]                  │
│   ・internal/config     : Lean生成 default.leanrein.json + Owner Ceiling + 自動ロールバック        │
│   ・internal/artifact   : (project_id, first_event_id)複合FK + 安全デタッチトリガ + 暗号化Export   │
│   ・internal/connector  : 公式 MCP go-sdk (2026-07-28互換) + mcp_servers起動SHA検疫 + Peer監査     │
│   ・internal/plugin     : 読込時毎回SHA-256再検証, external_process JSON + wazero(2秒強制停止)     │
│   ・internal/tools      : tools/*.json ACI + Egressドメインプロキシ + Gate0保護・資格情報ゼロSCM   │
│   ・internal/store      : modernc/ncruces(+fts5.Register), PRAGMA fk=1, db/schema.sql 単一Writer   │
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Capability 配車・1スロット保証範囲・OS×ツール×プロキシ隔離仕様

### 4.1 タイムアウト分離・プラン枠退避・1スロットGPUの保証条件とABBA競合排除
1. **接続死活と長文 Prefill 期限の分離**：`probe_dial_timeout_ms`（既定 `200ms`）と `prefill_ttft_timeout_ms`（既定 `60,000ms`）を分離する。
2. **サブスク枠逼迫時の文脈引き継ぎ**：`plan_quota_windows.used_bps >= 9500` 到達時は直前確定 `Step` から切替先（ローカル Tier C/D または別系列 API）の文脈上限に合わせて自動圧縮再開する。
3. **1スロットGPUとABBA競合排除**：対話ターンは常に背景バッチ・性能計測をプリエンプトし、割り込みを受けた Gate 4 ABBA 試行は `invalidated_by_preemption` として自動再計測する。

### 4.2 OS × ツール × Egress 強制マトリクス（ドメインプロキシ＋Gate 0 保護 SCM 隔離）

| 対象経路 / ツール | 適用される Egress 軸 | OS別強制手段（macOS / Linux / Windows） | 資格情報・ドメイン・Gate 0 制御 |
| :--- | :--- | :--- | :--- |
| **LLM / STT / TTS / VLM** | `inference_egress` | Go `net.Dialer` CIDR/ホスト毎回検証 | キーはコアメモリのみ保持 |
| **Bot返信 / 明示Connector** | `channel_connector_egress` | Go `net.Dialer` + 許可リスト + Outbox | コア内 OAuth/Keychain のみ |
| **外部AIピア / 公認ACP (`peer_dispatch`)** | `inference == cloud_allowed ∧ channel != none` | コア内 `peer_connectors` / 無改変公式CLI (`official_harness_acp` 1人1垢隔離) | 同意済み Peer Dispatch Packet のみ送出（`packet_sha256` 記録・トークン中継禁止） |
| **`bash` / `stdio MCP` / `CDP ブラウザ`** | `min(inference, channel)` | **macOS**: `sandbox-exec` Seatbelt + `Setsid` PGID<br>**Linux**: `unshare -n` + Landlock + `Setsid`（任意で外部 `gVisor runsc`）<br>**Windows**: WFP 通信遮断 + AppContainer/Restricted Token + Job Object | 直接外部通信・直接DNS全遮断。通信はコア内 **Egressプロキシ**（`/status.egress_denied_recent[]` と `leanrein egress suggest` で可視化）、Git/PR/Releaseは **Gate 0 保護 SCMプロキシ** のみ経由。強制不能環境は起動前 Fail-Closed。 |

---

## 5. 設定管理（Self-Documented JSON SSOT）＆ SQLite カーネル DDL 構成

*Deterministic First, Prose Last* 原則に基づき、v0.9.4 まで設計書本文にインライン展開していた設定 JSON と SQLite DDL（約1,520行）を機械検証可能な実行ファイルへ完全分離し、Gate 1・Gate 3 で常時ドリフト検査を行う。

### 5.1 Self-Documented JSON 設定スキーマ（SSOT: [spec/LeanRein/ConfigSchema.lean](spec/LeanRein/ConfigSchema.lean) → [config/default.leanrein.json](config/default.leanrein.json)）

全設定葉は `Description` / `Range` / `Default` / `Setting` の4フィールドを必須とし、`lake exe leanrein-gen --emit ../config/default.leanrein.json` で決定論的に生成・`--check` で一致検査される（定理 `LeanRein.ConfigSchema.canonical_leaf_count` で全22葉を保証、Owner Ceiling 超過不能性と冪等性を `LeanRein.ConfigSchema.ceiling_monotone` / `LeanRein.ConfigSchema.ceiling_idempotent` で証明）。

| セクション | 設定キー（計22葉） | 既定値と統制上の役割 |
| :--- | :--- | :--- |
| **`server`** (5葉) | `deployment_mode`, `bind_addr`, `internal_admin_addr`, `allowed_origins`, `trusted_lan_cidrs` | `127.0.0.1:8420` 公開APIと `127.0.0.1:8421` 内部管理APIの分離、`same-origin` CSRF防御、Tailscale/LAN メッシュCIDR定義。 |
| **`security`** (3葉) | `max_inference_egress`, `max_channel_connector_egress`, `daily_cloud_budget_micro_usd` | **Owner Ceiling**：プロジェクトや実行時要求がいかなる値を指定しても超えられない2軸 Egress 上限と日次クラウド予算（既定 `$5.00/日`、10%対話予約）。 |
| **`egress_proxy`** (2葉) | `allowed_domains`, `unknown_domain_action` | サンドボックス子プロセスが到達可能なドメイン接尾辞リストと未知ドメイン遮断方針（既定 `"deny"`）。 |
| **`routing`** (5葉) | `probe_dial_timeout_ms`, `prefill_ttft_timeout_ms`, `min_decision_conf_bps`, `min_output_quality_bps`, `reserved_interactive_slots` | `200ms` 死活検知と `60s` Prefill TTFT の分離、Jev 判定閾値 `7500 bps`、品質昇格閾値 `7000 bps`、対話優先スロット確保。 |
| **`collab_and_factory`** (7葉) | `max_collab_hops`, `default_chain_budget_micro_usd`, `max_auto_issues_per_day`, `heartbeat_interval_sec`, `loop_window_size`, `loop_repeat_threshold`, `stall_window_steps` | AI間委譲上限 `3` ホップ、チェーン予算 `$1.00`、自動起票上限 `3件/日`、心拍 `60s`、10回窓5回反復＆8 Step意味的停滞検知。 |

### 5.2 SQLite スキーマ全体構成（SSOT: [db/schema.sql](db/schema.sql) ／ 検証スイート: [tests/sqlite_adversarial_test.py](tests/sqlite_adversarial_test.py)）

スキーマ規模は **通常表 `51` ＋ `tokenize='trigram'` FTS5 仮想表 `2`（`sqlite_master` テーブル総数 `61`）・トリガ総数 `48`** で構成される。`ncruces/go-sqlite3` ビルドタグ利用時はオープン前に必ず `sqlite3.AutoExtension(fts5.Register)`（`github.com/ncruces/go-sqlite3/ext/fts5`）を呼び出す。

| ドメイン群 | 主なテーブル（[db/schema.sql](db/schema.sql)） | 主要トリガ・複合FK不変条件（全48トリガ） |
| :--- | :--- | :--- |
| **0. 主体・AIピア接続** | `principals`, `peer_connectors` | `transport × trust_zone` `CHECK` 拘束、`ai_peer_requires_connector_*`、`acp_owner_must_be_human_*`（公認ACPの1人1垢人間拘束）。 |
| **1–3. 案件・空間・プロファイル** | `projects`, `project_members`, `agent_profiles`, `sessions`, `space_members` | `ai_peer_no_admin_*`、最後のオーナー保護 `project_last_owner_guard_*`、失効連動 `revoke_cascades_space_members`、外部クラウド/ACPの `workspace_worktree` 拒否 `space_member_guard_*`。 |
| **4–5. 協業ラウンド・Run・Taint** | `collab_chains`, `collab_rounds`, `run_model_families`, `runs`, `step_snapshots`, `collab_hops`, `review_verdicts` | `spent + reserved <= budget`、交代時 `editor_epoch` 増加強制 `chain_lead_editor_guard_*`、不変名簿 `collab_round_immutable`、自己査読・系列偽装拒否 `verdict_guard_*`、単調昇格 `runs_taint_monotonic`。 |
| **6–7. イベント・FTS5・抜粋共有** | `events`, `events_fts`, `run_spans`, `artifacts`, `session_artifact_refs`, `topics`, `topic_spans`, `topic_shares`, `topic_share_items`, `topic_share_items_fts` | 日本語 `trigram` FTS5 同期、`topic_bd_detach_shares` / `artifact_bd_detach_share_items` 安全デタッチ、元発言削除時の `[deleted_by_author]` 墓標スクラブ＆復活禁止 `topic_share_item_bounds_*`。 |
| **8. チャネル・単一勝者Outbox** | `channel_installations`, `channel_conversations`, `channel_principals`, `channel_deliveries`, `external_effects`, `effect_artifact_holds` | `peer_dispatch_egress_guard_*`（2軸Egress＆ACP本人Run強制）、Egress降格時 `project_egress_downgrade_evicts_external`、同意撤回時 `consent_revocation_cancels_prepared_peer_dispatch`。 |
| **9. 供給網検疫・プラン枠・自動化** | `connectors`, `plan_quota_windows`, `mcp_servers`, `mcp_tool_pins`, `memory_quarantine`, `skill_quarantine`, `plugins`, `automations`, `automation_fires` | `stdio` MCP の `artifact_sha256` 必須制約（MIOU起動マルウェア対策）、`automation_fires (automation_id, fire_slot_key)` 冪等キー。 |
| **10. WebAuthn生体端末・承認・マージ** | `merge_policies`, `merge_queue`, `paired_devices`, `owner_playbooks`, `approval_challenges`, `approvals` | ウェアラブル画面詐称禁止 `paired_device_guard_*`、肯定形 `NOT EXISTS` ロール検査＋1回限り `approval_challenges` 同一Tx消費＋外部Taint委任公開禁止 `approvals_human_role_guard_*`、`merge_queue_requires_approval_*`。 |
| **11. 5資産リリース系譜・予算台帳** | `release_ledgers`, `release_asset_receipts`, `release_rechecks`, `defect_gate_ledger`, `usage_ledger`, `snapshot_locks`, `push_subscriptions` | 全5 Tier-1 資産（`<= 30 MiB`）`smoke_verified` 強制 `release_ledger_guard_*`、公開後レシート不変化 `release_receipt_after_publish_*`、再検査失敗時の同一Tx自動配布停止 `release_recheck_auto_yank`。 |

---

## 6. 公開 API v1 全一覧・透明性/プラン枠可視化・Step巻き戻し・受信MCP仕様

### 6.1 公開 LeanRein API（`/api/v1/*`）および内部管理 API（`/internal/v1/*`）
- **プロジェクト・メンバー・ピア管理**：`GET/POST/PUT/DELETE /api/v1/projects`、`/api/v1/projects/{id}/members`、`/api/v1/peer-connectors`、`/api/v1/merge-policies`、`GET /api/v1/releases`。
- **`GET /api/v1/status`（透明性ハブ）**：`state`、`last_heartbeat_at`（`> 180s` stale 警告）、`continues_if_laptop_closed` に加え、① `tools_dropped[]`、② `egress_denied_recent[]`（`leanrein egress suggest` 連携）、③ `instruction_files[]`（`AGENTS.md` の `principal | untrusted` 判定状態）、④ `model_regression_suspected`（週次カナリア劣化警告）を返却。
- **`GET /api/v1/usage`（`leanrein usage --json` / `leanrein prompt-size`）**：6階層予算残額（`spent + reserved`）、`plan_quota_windows`（5時間窓・週枠・月次クレジット残量）、および固定プロンプトのトークン内訳を返却。
- **Run・事前見積り・Step巻き戻し**：`POST /api/v1/sessions/{id}/runs`（`202 Accepted`；`?dry_estimate=true` で `p50 / p90` 予想費用返却）、`GET /api/v1/runs/{run_id}`（削除後 `410`）、`GET /api/v1/runs/{run_id}/trace`、`POST /cancel`、`POST /interrupt`、**`POST /api/v1/runs/{run_id}/rewind`**（`step_snapshots` の `tree_sha` へ Bash 変更ごと作業ツリーを復元）。
- **生体ペアリング端末・1回限りチャレンジ承認**：`POST /api/v1/runs/{run_id}/takeover`、`/return-control`、`GET/POST/DELETE /api/v1/devices`、`POST /api/v1/approvals/{approval_id}/challenge`、`POST /api/v1/approvals/{approval_id}`。
- **双方向 MCP ＆ その他エンドポイント**：**`POST /api/v1/mcp`** および CLI **`leanrein mcp-serve --project <id>`**（§12.7）、`/search`, `/artifacts`, `/sessions`, `/topics`, `/topics/share`, `/export`, `/voice/sessions`, `/channels`, `/profiles`, `/connectors`, `/plugins`, `/automations`, `/memory/quarantine`, `/skills/quarantine`, `/config`, `/health`、`POST /internal/v1/automations/tick`。破壊的変更は禁止し最低 `90日` の並行維持期間を保証する。

### 6.2 SSE 正常切替＋満杯・通知欠落回復
ライブ購読先行開始 → `K < event_id <= W` 再生 → `replay_sync { watermark_event_id: W }` → `<= W` の重複デルタ破棄 → `(run_id, turn_seq)` 確定置換により、再接続時も同一状態へ収束する。

---

## 7. サーフェス設計と Tier E（Cloudflare Computer）成立条件

### 7.1 ローカル〜チーム共通の3サーフェス
1. **携帯音声・生体端末モード（Portable Voice & WebAuthn Hub）**：端末側にベンダー資格情報を一切置かず `LeanRein` ハブ1箇所へ接続して全資産を指揮する。WebAuthn UV検証または端末鍵チャレンジ署名を直接返す端末は `hardware_biometric` で高リスク承認まで完結し、ベンダークラウド経由ウェアラブル（Muse Charm 等）は `session_token`（標準操作＋スマホ承認転送）として扱う。
2. **CLI ＆ 既存 IDE 用・統制付き MCP ブローカー（`leanrein mcp-serve --project <id>`）**：Antigravity / Claude Code 等から Grok・GPT・OpenRouter・ローカル 100B GPU を SQLite 統制下で呼び出す。
3. **自律開発・協業ワークスペースモード（Autonomous Factory & Collab Mode）**：抜粋共有・`continues_if_laptop_closed`・`tools_dropped` 監査表示・`collab_rounds` 盲検査読比較・`run_spans` トレースを単一軽量 PWA（`<= 3,000`行・`<= 200 KB`）で提供する。

### 7.2 Tier E「My Own Agent on Cloudflare Computer」成立条件（Phase 5 独立検収）
① `202 Accepted` 前の DO SQLite 完全エンベロープ先行耐久化、② `writer_epoch` による DB・スナップショット・新規外部副作用開始の全フェンシング、③ 並行 Run 保護休止＋ワンショット `Alarm` 毎回再設定、④ 失効後の新規 `GET` / `Range` 0秒失効を独立検収する。

---

## 8. 形式検証の保証範囲明示（Lean 4 実証定理対応表）＆ `Gates 0–5` 機械ゲート仕様

### 8.1 Lean 4 機械検証済み定理（全23定理）と Go 実装・`DeterminismEnv` の対応表

Lean 4 は抽象状態機械の不変条件を機械証明し（[spec/LeanRein.lean](spec/LeanRein.lean) の `run_meta` により全23定理の存在・`ConstantInfo.thmInfo` 種別・モジュール一致をコンパイル時強制）、Go 実装とは **`DeterminismEnv`**（`Clock` / `IDGen` / `ParallelOrder` / `ExternalResponses` / `ApprovalCancelSeq`）を介した `spec-oracle` 差分試験および `go test -race` クラッシュ再開リプレイ試験で接続する。

| Lean 4 モジュール | コンパイル検証済み定理名（`spec/LeanRein/*.lean`） | 対応する Go 実装 / SQLite トリガ | 保証される不変条件 |
| :--- | :--- | :--- | :--- |
| **`ConfigSchema`** | `LeanRein.ConfigSchema.ceiling_monotone`<br>`LeanRein.ConfigSchema.ceiling_idempotent`<br>`LeanRein.ConfigSchema.canonical_leaf_count` | `internal/config.ResolveEffective`<br>`leanrein-gen --check` | 2軸 Egress・日次予算が Owner Ceiling を決して超えず、再投影が冪等であり、全22設定葉が SSOT と一致する。 |
| **`AgentLoop`** | `LeanRein.AgentLoop.terminates`<br>`LeanRein.AgentLoop.stall_halts_after_warning`<br>`LeanRein.AgentLoop.hop_limit_safe_checkpoint` | `internal/run.ExecuteLoop`<br>`collab_chains` `CHECK`制約 | `maxTurns` 到達で確実に停止し、8 Step 意味的停滞は警告後に `loopDetected` で停止、ホップ・予算超過時は `waitingHumanCheckpoint` へ安全遷移する。 |
| **`CapabilityRouter`** | `LeanRein.CapabilityRouter.transport_zone_sound`<br>`LeanRein.CapabilityRouter.egress_no_leak` | `internal/capability`, `space_member_guard_*`, `peer_dispatch_egress_guard_*` | `vendor_api / a2a / official_harness_acp` は `external_cloud` かつ `workspace_worktree` 不可に拘束され、2軸 Egress・有効コネクター・全員同意なしに外部送出されない。 |
| **`BudgetLedger`** | `LeanRein.BudgetLedger.no_overspend`<br>`LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun`<br>`LeanRein.BudgetLedger.quota_evacuates_before_exhaustion` | `internal/budget.Reserve6Tier`<br>`plan_quota_windows` | 全6階層で `spent + reserved <= cap` を維持し、未精算並列予約による上限突破を遮断、サブスク枠 `>= 9500 bps` で自動退避する。 |
| **`SessionRun`** | `LeanRein.SessionRun.fork_point_in_time_isolated`<br>`LeanRein.SessionRun.share_same_project_and_frozen`<br>`LeanRein.SessionRun.tombstone_irreversible`<br>`LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel` | `internal/session`, `internal/topic`, `topic_share_item_bounds_*`, `external_effects` | 分岐後の親イベント非混入、抜粋共有の同一案件・凍結境界保証、墓標化の不可逆性、Outbox 単一勝者リースと失効・降格時の送信前自動取消。 |
| **`ApprovalAcl`** | `LeanRein.ApprovalAcl.taint_monotonic`<br>`LeanRein.ApprovalAcl.write_local_no_approval_fatigue`<br>`LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge`<br>`LeanRein.ApprovalAcl.delegated_policy_blocks_external_taint_release`<br>`LeanRein.ApprovalAcl.cross_family_quorum_sound`<br>`LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks` | `runs_taint_monotonic`, `approvals_human_role_guard_*`, `collab_round_*`, `verdict_guard_*`, `release_ledger_guard_*`, `release_recheck_auto_yank` | Taint 単調昇格、隔離 worktree 内 `write_local = 1500 bps < 2500`（承認疲れゼロ）、`>= 7500` 単体承認の生体＋未使用チャレンジ必須、外部Taint時の委任公開禁止、異種系列盲検査読定足数、全5資産検収＋再検査失敗時の自動 `yanked`。 |
| **`HashEdit`** | `LeanRein.HashEdit.atomic_preserve_on_mismatch`<br>`LeanRein.HashEdit.rewind_restores_exact_tree` | `internal/tools.ApplyHashEdit`<br>`POST /api/v1/runs/{id}/rewind` | `LINE#HASH` 不一致時は元バッファを1バイトも壊さず保持し、Step 巻き戻しは記録済み `tree_sha` を厳密復元する。 |

### 8.2 `Gates 0–5` 機械ゲート仕様（マニフェスト: [ci/gates_manifest.json](ci/gates_manifest.json) ／ 実行器: [scripts/check_all_gates.sh](scripts/check_all_gates.sh)）

- **Gate 0 (`Immutable Trust Core` 保護、[ci/trust_core.paths](ci/trust_core.paths))**：`spec/**/*.lean`、`db/schema.sql`、`config/default.leanrein.json`、`api/openapi.v1.yaml`、`capability/catalog.json`、`config/rubrics/**`、`ci/**`、`scripts/check_all_gates.sh`、`tests/{goldens,planted_faults}/**`（無断 `t.Skip` 追加禁止含む）、`CODEOWNERS`、`.leanrein/{task,trusted_instructions}.json` を保護。例外変更は人間 `owner` の画面差分付き生体承認 `trust_core_override`（`>= 9500 bps`, `visual_diff_capable = 1`, 15分失効）のみ。
- **Gate 1 (Formal & Codegen)**：`cd spec && lake build` ＋ `python3 ci/check_lean_axioms.py`（`0 sorry`・未承認公理ゼロ）＋ `lake exe leanrein-gen --check ../config/default.leanrein.json`。
- **Gate 2 (Hygiene, Bloat Guard & 4-Doc Sync)**：[監査対象実装](doc/Audit.md) `<= 15,000`行（各監査単位 `<= 2,000`行）・単一ファイル `<= 500`行、`go.mod` 直接依存 `<= 20`（外部 LLM SDK `0`個）、MIT/Apache-2.0/BSD-3-Clause のみ許可、全5 Tier-1 実バイナリ `<= 30 MB`・起動 `p95 <= 50ms`、日英 MD/HTML 4文書の12章構造・定理参照同期検査。
- **Gate 3 (Oracle, Per-Target Pure-Go SQLite & Planted-Fault `>= 90%`)**：`python3 tests/sqlite_adversarial_test.py`（51通常表＋2 FTS5＋48トリガ逆境回帰）および全5ターゲット実バイナリでの日本語 `trigram` FTS5・MCP `2026-07-28` 往復・`wazero` 2秒強制停止・OSサンドボックス秘密読取失敗・Planted-Fault 殺傷率 `>= 90%`。
- **Gate 4 (Statistical ABBA)**：SQLite Writer/FTS 交互 ABBA 必須（v1 出荷時は Phase 4 対象の `webrtc_voice_slo` と非GPU変更時の `gpu_abba` のみ `not_applicable` 許容）。
- **Gate 5 (Red-Team Eval, Approval-Fatigue Budget & Weekly Canary)**：`pass^4`、最小参照比オーバーヘッド `<= 1.20x`、`approvals_per_resolved_issue` 中央値 `<= 3`、および週次カナリア劣化検知。

---

## 9. Go プロジェクト構成

```text
leanrein/
├── cmd/leanrein/main.go        # serve / mcp-serve / devices / status / usage / prompt-size / egress / rewind / chat / run / approve / automation / plugin
├── internal/
│   ├── config/                 # Self-Documented JSON (default.leanrein.json), Owner Ceiling, 自動ロールバック
│   ├── principal/              # peer_connectors(transport×zone/ACP), taint_class, risk_score_bps 認可
│   ├── api/                    # Public(/api/v1: /status, /usage, /rewind, /runs/{id}/trace & takeover, /mcp) / Internal分離, SSE
│   ├── session/                # Prefix順序固定, .leanrein/trusted_instructions.json(AGENTS.md SHAピン), 80%Compaction+DB照合
│   ├── topic/                  # ローカル自動トピック分割, (share_id,project_id)複合FK共有, 安全デタッチ & 墓標スクラブ
│   ├── run/                    # ReAct参照ループ(3種停滞検知), DeterminismEnv再生ログ, step_snapshots, collab_rounds
│   ├── artifact/               # (project_id, first_event_id)複合FK, TTL回収, 既定暗号化Export
│   ├── capability/             # 外部SDKゼロ・標準net/http 3プロトコル直実装(openai_compat/anthropic_messages/google_genai)
│   ├── router/                 # Jev/Local Decider, 1枠時分割, plan_quota_windows 95%退避, 週次カナリア劣化検知
│   ├── budget/                 # 6階層予算(spent+reserved合算), dry_estimate(p50/p90), サブスク枠統合管理
│   ├── profile/                # AgentProfile版FK, memory_quarantine + skill_quarantine(外部SKILL.md静的注入検査)
│   ├── channel/                # channel_id×thread×sender 分離, 公式署名検証 + 外部Gateway双方向HMAC署名
│   ├── connector/              # 公式 modelcontextprotocol/go-sdk (2026-07-28互換), mcp_servers起動SHA検疫, Peer監査
│   ├── plugin/                 # 読込時毎回SHA-256再検証・自動更新禁止, external_process JSON + wazero(2秒強制停止)
│   ├── automation/             # .leanrein/task.json, Gates 0-5, collab_rounds定足数, merge_queue, 5資産release_ledgers
│   ├── tools/                  # tools/*.json ACI定義, ドメイン検証Egressプロキシ, Gate0保護・資格情報ゼロSCMプロキシ, hash_edit
│   ├── store/                  # modernc v1.64+ 既定 + ncruces v0.38+ (fts5.Register必須), PRAGMA fk=1, db/schema.sql 単一Writer
│   └── cli/                    # CLIサーフェス
├── spec/                       # Gate 0 保護: Lean 4.36.0 形式仕様 (LeanRein.lean + 7サブモジュール + leanrein-gen)
├── db/schema.sql               # Gate 0 保護: SQLite 3 完全DDL (通常51表 + FTS2 + 全48トリガ)
├── config/default.leanrein.json# Gate 0 保護: Lean SSOT から生成された22項目 Self-Documented JSON
├── capability/catalog.json     # Gate 0 保護: モデルID・model_family・単価・出典URL・早期警戒指標(R1-R7)
├── web/                        # 軽量PWA (<=3,000行 / <=200KB)
├── deploy/cloudflare/          # Phase 5: DO先行耐久Gatekeeper (<=300行)
├── ci/                         # Gate 0 保護: trust_core.paths, gates_manifest.json, check_lean_axioms.py
├── scripts/check_all_gates.sh  # Gate 0–3 統合自動検証スクリプト
├── tests/                      # sqlite_adversarial_test.py, goldens/, planted_faults/, evals/canary/
└── ARCHITECTURE.{md,html,en.md,en.html}, CREDITS.md, CODEOWNERS, go.mod
```

---

## 10. 実装順序とマイルストーン合格基準（v1 コア出荷優先）

| Phase | 実装・検証対象 | 必須合格シナリオ（Acceptance Criteria） |
| :--- | :--- | :--- |
| **Phase 0: 契約凍結・Lean 4・純Go SQLite基盤** | `spec/LeanRein/*.lean`（全23定理）、`db/schema.sql`（51表＋FTS2・48トリガ）、`config/default.leanrein.json`、`scripts/check_all_gates.sh` | `lake build`（`0 sorry`・未承認公理ゼロ）、`leanrein-gen --check`、逆境SQLiteテスト全通過、全5ターゲット実バイナリ（`<=30MB`・起動 `p95<=50ms`）での日本語 `trigram` FTS5 確認。 |
| **Phase 1–2: 3プロトコル・WebAuthn携帯ハブ・統制MCPブローカー** | 標準 `net/http` 3プロトコル、`paired_devices`＋`approval_challenges` 署名検証、`leanrein mcp-serve --project`、`taint_class`、`/rewind` | WebAuthn生体端末での1回限りチャレンジ承認（リプレイ・失効端末はDB拒否）、IDEからの `mcp-serve` 呼び出し（LAN限定時の外部送信事前遮断）、`write_local` 承認疲れゼロ自走。 |
| **Phase 3: 封じ込めプロキシ・異種AI/ACP協業・5資産公開（v1出荷）** | 各OSサンドボックス（Windows WFP/AppContainer含む）、Egress/Gate0 SCMプロキシ、`peer_connectors`、`collab_rounds`、`merge_queue`、`release_ledgers` | サンドボックス秘密読取100%失敗、Egress降格・同意撤回時の未送信Outbox即取消、異種系列定足数→マージ→5ターゲットスモーク検収→再検査失敗時自動 `yanked`。 |
| **Phase 4: WebRTC極限音声SLO・カナリア検収（v1.x）** | WebRTC Barge-in 低遅延化、`owner_playbooks` 段階開放、週次カナリア | Barge-in `p95 <= 300ms`・初回応答 `p95 <= 1,500ms` ABBA達成、Planted-Fault `>=90%`、Overhead比 `<=1.20x`。 |
| **Phase 5: Tier E クラウド版（独立リリース判定）** | Cloudflare Computer：DO先行耐久、`writer_epoch` フェンシング、0秒失効 | VM強制終了からの完全復元と旧世代外部送信拒否を確認後に独立リリース。 |

---

## 11. エージェント実行・3プロトコル直実装・承認疲れ解消・供給網検疫仕様

### 11.1 エージェントループ・3種ループ/意味的停滞検知（`LeanRein.AgentLoop`）
- `1 Step = 1回のモデル呼び出し + ツール実行群`。`human_takeover == 1` 時は即時一時停止する。
- ① 同一 `(tool_name, canonical_args_hash)` **連続3回一致**、② 直近10回窓内で **5回一致**（ピンポン検知）、③ 直近 **8 Step の間に新規 `verify_cmd` 合格・未出現 `tree_sha`・新規 `Artifact` のいずれも無い意味的停滞（または `tree_sha` 循環）** を検知し、初回警告後に解消しなければ `loop_detected` で停止する（`LeanRein.AgentLoop.stall_halts_after_warning`）。

### 11.2 Prefix Cache 順序固定・owner承認 `AGENTS.md` ピン・Compaction 事実照合
- プロンプト先頭を `[1. System] → [2. Tools] → [3. AgentProfile] → [4. AGENTS.md] → [5. Memory] → [6. Compaction要約] → [7. 直近履歴]` に固定する。`.leanrein/trusted_instructions.json` のオーナー承認 SHA と一致する `AGENTS.md` のみ `trust = 'principal'`（`taint_class = 'repo_pinned'`）とし、未承認変更は `trust = 'untrusted'` として `/status.instruction_files[]` に表示する。
- 80% Compaction 時は保留承認ID・変更diff・最新SHAを DB と worktree から機械挿入し、直後 Step で `compaction_verify` 照合を行う。

### 11.3 外部SDKゼロ・3ワイヤープロトコル直実装（約1,000行）
1. **`openai_compat`（Chat Completions ＆ AAIF `Open Responses` SSE）**：OpenAI、xAI Grok、**OpenRouter（200+モデル・プロバイダ優先順・実費照会）**、DeepSeek、および全ローカル推論エンジン（`LeanSonic` / `llama.cpp` / `Ollama` / `vLLM` / `SGLang` / `MLX` / `Workers AI`）を単一ドライバで処理する。
2. **`anthropic_messages`**：Claude `/v1/messages` ネイティブ（`cache_control` 境界・`thinking`・`tool_use` ストリーム結合）。
3. **`google_genai`**：Gemini ネイティブ REST/SSE（`inlineData` / `fileData` マルチモーダル・思考署名・関数宣言）。

### 11.4–11.8 `taint_class` 単調昇格・Egress/Gate0 SCMプロキシ・6階層予算
- **`taint_class` 単調昇格**：`none (0) < repo_pinned (1) < external (2)` を `LeanRein.ApprovalAcl.taint_monotonic` と `runs_taint_monotonic` トリガで強制する。汚染中の記憶書込みは `memory_quarantine` へ隔離する。
- **Egress / Gate 0 SCMプロキシ**：子プロセスの直接通信・DNS・資格情報を全遮断し、`ci/trust_core.paths` 変更拒否、`main` 直接push拒否、`max_open_agent_prs = 3`・`max_agent_prs_per_day = 5` 上限でレビューパンクを防ぐ。
- **6階層予約予算**：全6階層で `spent + reserved + req <= cap` を単一 Writer Tx で検査し、`?dry_estimate=true` で `p50 / p90` 見積りを返す。

### 11.9 承認疲れゼロの `risk_score_bps` と供給網検疫（MIOU対策・`wazero` 2秒強制停止）
- **算式**：`risk_score_bps = max(action_floor_bps, min(10000, base + boundary_taint_penalty + target_bonus))`。隔離 `git worktree` 内の編集（`write_local`）は `boundary_taint_penalty = 0` のため汚染状態によらず `1500 bps < 2500` で常時自動許可され（`LeanRein.ApprovalAcl.write_local_no_approval_fatigue`）、`step_snapshots` によりいつでも `/rewind` できる（`LeanRein.HashEdit.rewind_restores_exact_tree`）。
- **高リスク生体承認（`7500 .. 10000`）**：`scm_merge (7500)`・`scm_release (7500)`・`trust_core_override (9500)` 等は登録端末公開鍵で直接検証した WebAuthn/端末鍵署名（`hardware_biometric`）と未使用 `approval_challenges` の単一Tx消費を必須とする（`>= 9500` は未操作15分失効、`trust_core_override` は `visual_diff_capable = 1` 必須）。
- **MIOU型起動マルウェア防衛**：`stdio` MCP サーバーは起動ごとにバイナリ SHA-256 を `mcp_servers.artifact_sha256` と照合し、初回は通信遮断サンドボックスで検疫する。プラグインは毎回 SHA-256 再検証・自動更新禁止とし、`wazero` フックは `WithCloseOnContextDone(true)` で2秒超過を強制中断する。

---

## 12. 異種AIピア／公認ACP接続・固定名簿盲検査読・単一認可表・5資産再開可能リリース・双方向MCPブローカー

### 12.1–12.4 公認ハーネス ACP・送出自動取消・固定名簿盲検査読（`collab_rounds`）
- **公認無改変ハーネス `official_harness_acp`**：利用者自身が正規サインインした無改変公式バイナリを 1人1垢人間 `owner_principal_id` 拘束・OAuthトークン非読取・`artifact_only / reviewer` 限定で呼び出す。万一規約理由の `403` 等が返った場合は即 `enabled = 0` に落とし自動再試行を一切行わない。
- **固定名簿盲検査読と異種系列定足数**：ラウンド開始時に `(chain_id, round_no, target_sha256, lead_principal_id, lead_model_family, required_reviewers_json, min_distinct_families)` を不変固定し、査読票の自己申告 `model_family` 偽装と自己査読を `verdict_guard_*` で拒否する。全必須査読者回答・`request_changes == 0`・`P0/P1 == 0`・`approve >= 2`・かつ集合 $F = \{\text{lead\_model\_family}\} \cup \{v.\text{model\_family} \mid v.\text{verdict} = \text{'approve'}\}$ が $|F| \ge \text{min\_distinct\_families}$（既定 `2`）を満たした時のみ合格とする（`LeanRein.ApprovalAcl.cross_family_quorum_sound`）。

### 12.5 単一決定表による統一アクション認可マトリクス

| アクション種別 (`target_kind` / `action_scope`) | `taint_class = 'none'` | `taint_class = 'repo_pinned'` | `taint_class = 'external'` | `merge_policies` 事前委任 (`delegated_policy`) | 必須現役ロール・DB/プロキシ強制条件 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **隔離 worktree 内編集** (`write_local`) | 自動許可 (`1500`) | **自動許可 (`1500`)** | **自動許可 (`1500`)** | 不要（自動） | `step_snapshots` 自動記録・常時 `rewind` 可 |
| **同一スレッド通常返信** (`channel_reply`) | 自動許可 | 自動許可 | **自動許可**（受信元スレッド固定） | 不要（自動） | 新規ファイル外部公開時のみ承認 |
| **別チャネル転送** (`channel_forward`) | 初回 `interactive` 承認 | 毎回 `interactive` 承認 | **毎回 `interactive` 承認**（Taint源表示） | **不可** | 当該案件の現役 `member` 以上 |
| **自動 Issue 起票** (`scm_issue`) | 上限内自動 (`<=3/日`) | 上限内自動（型検証済） | `interactive` 承認 | 非コア上限内のみ可 | 重複排除＋SPDX記録 |
| **作業 push / PR 作成** (`scm_push`, `scm_pr`) | `leanrein/*` 自動可 | 上限内 (`open<=3, <=5/日`) 可 | **PR作成時 `interactive` 承認** | 非コア Draft PR のみ可 | `main` 直接push拒否・Review Packet必須 |
| **PR マージ** (`scm_merge`) | `owner` `interactive` / 有効方針 | `owner` `interactive` / 有効方針 | `owner` `interactive` / 有効方針（再検証） | **非コア範囲のみ可**（owner現役・30日以内） | `merge_queue` 直列化＋全必須Gates合格＋異種定足数 |
| **Git タグ ＆ リリース公開** (`scm_release`) | `owner` `hardware_biometric` / 方針 | `owner` `hardware_biometric` / `merge_and_release` | **`owner` `hardware_biometric` 1回チャレンジのみ（方針不可）** | **`external` Taint 無し時のみ可** | 同一案件 `tag:vX.Y.Z` 承認＋全5資産 `smoke_verified` |
| **Gate 0 保護領域変更** (`trust_core_override`) | **`owner` 画面差分＋生体** | **`owner` 画面差分＋生体** | **`owner` 画面差分＋生体（15m失効）** | **絶対不可（DB禁止）** | `visual_diff_capable=1`＋1回チャレンジ＋台帳記載 |

### 12.6 マージキュー直列化・公開レシート不変化・自動 Yank 公開検収
- `merge_queue` は部分一意索引 `merge_queue_one_live_entry` で多重投入を防ぎ、`status = 'merged'` 遷移時に承認済み `scm_merge` 行をトリガ強制する。
- 全5 Tier-1 資産（各 `<= 30 MiB`）が `smoke_verified` を完了するまで `published` 遷移を拒否し、公開後は5件の `release_asset_receipts` を変更・削除禁止トリガで永久固定する。公開後の再検査 `release_rechecks` で1件でも異常が記録された場合、`release_recheck_auto_yank` トリガが同一Txで親 `release_ledgers` を `yanked`（配布即時停止）へ自動遷移させる。

公開中のリリースでハッシュが一致しないか、ダウンロードに失敗した場合に限り、対象の公開状態と検査結果を同時に `yanked` に変更します。成功時や公開中以外の状態では両方の値を維持します。API と自動再検査は、トリガーの実行結果が Lean から生成した Go の判定と一致しなければ、再検査の記録を含めて更新を取り消します。SQL、Go、6状態と3結果を組み合わせた18件の期待値は同じ Lean 定義から生成します。

公開時に `release_ledgers.published_at` を一度だけ記録します。公開後に配布を停止しても、公開時刻と5件の資産記録は変えられません。親レコードの削除や差し替えも拒否します。公開前に取りやめた場合は公開時刻が未設定のままなので、資産記録を編集できます。Go と SQLite は、現在の状態と公開時刻の有無から同じ Lean の規則で判定します。

旧 Go 版を更新する前にサービスを止め、保存先全体をバックアップしてください。初回起動で既知のトリガー定義を移行します。旧版に戻すには更新前のバックアップが必要です。移行前に失われた記録や消された公開時刻は復元できないため、過去に配布を停止したリリースは公開時の控えと照合してください。

### 12.7 統制付き IDE マルチLLM MCP ブローカー ＆ 外部スケジューラ受信契約（`leanrein mcp-serve` / `POST /api/v1/mcp`）
1. **Toolset A（既存IDE向けマルチLLMブローカー：`consult_peer` / `run_cross_family_review` / `list_models_and_quota`）**：`leanrein mcp-serve --project <id>` で案件・課金先スコープを固定し、すべての外部モデル呼び出しを `external_effects(target_kind='peer_dispatch')` の2軸 Egress トリガ・同意・6階層予算へ通す。添付ファイルはコア自身が `.env` / `secrets/**` を除外してワークスペースから読み取り、返却応答には `trust = 'untrusted'` と `packet_sha256` を付与する。
2. **Toolset B（外部スケジューラ受信：`start_scheduled_task` / `get_run_status` / `collect_run_result`）**：`params` は常に `trust = 'untrusted'`（`taint_class = 'external'`）として扱い、`(automation_id, fire_slot_key)` に対する同一 `params_sha256` は冪等返却、異なる `params_sha256` は `409 Conflict` で拒否し、完了配信時も現役ロールを再照合する。
