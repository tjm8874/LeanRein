# LeanRein

**[LeanRein v2.0.2](native/README.ja.md)** は、実行管理を Lean 4 で実装した AI エージェントハーネスです。Linux amd64 を主な配布対象とし、AI 呼び出し、応答の逐次配信、途中取消、予算精算、再起動後の復旧を [v2 API](native/openapi.v2.json) から利用できます。

[Linux 版の配布先](https://github.com/tjm8874/LeanRein/releases/tag/v2.0.2) · [起動と API の使い方](native/README.ja.md) · [English](native/README.md) · [Go 版との比較試験](native/comparison/README.md)

**Go 版を利用中の方へ**　[Go 版 v1.19.0](https://github.com/tjm8874/LeanRein/releases/tag/v1.19.0) は引き続き利用できます。v2 は別の API と専用の状態ディレクトリを使います。v1 の72操作、GUI、MCP を使うアプリは v1 のバージョンを固定してください。以下の6節は Go 版の説明です。

**[English (`README.md`)](./README.md)** ｜ **日本語 (`README.ja.md`)** ｜ **[詳細設計書 (日本語 MD)](./ARCHITECTURE.md)** ｜ **[詳細設計書 (日本語 HTML)](./ARCHITECTURE.html)** ｜ **[Architecture Spec (EN MD)](./ARCHITECTURE.en.md)** ｜ **[Architecture Spec (EN HTML)](./ARCHITECTURE.en.html)**

---

## 1. なぜわざわざ新しいハーネスを作るのか？（Why `LeanRein`?）

既存の AI コーディングツールやローカルエージェントには、個人や小規模チームが長く使い続けるうえで **4 つの大きな壁** があります。

1. **巨大すぎて中身を追えない（肥大化とブラックボックス化）**  
   TypeScript / Electron / Tauri ベースの既存ツールは数千ファイル・約 200 MB 超に膨れ上がり、大量の外部 SDK を抱えています。自分の PC のファイルや秘密鍵に触れるソフトなのに、全体像を人間が監査できません。
2. **「1 社のモデル縛り」か「野放しの外部ルーター」の二択になっている**  
   大手ベンダー公式の IDE・ハーネスは自社系モデル（例：Gemini と Claude のみ等）に最適化されており、競合他社の主力モデルや自宅の 100B ローカル GPU（`LeanSonic` 等）を自由に組み合わせにくい構造があります。逆に単純な中継ツールを使うと、秘密ファイルの流出や API 課金の暴走を防げません。
3. **外出先と自宅 PC が分断され、端末ごとに鍵を置く羽目になる**  
   ノート PC・スマホ・ウェアラブル端末のそれぞれに API キーや認証情報を入れると紛失時のリスクが高く、「自宅の GPU や開発環境を外から安全に 1 箇所で操る窓口」がありません。
4. **プロンプト頼みの安全策と「承認ボタン疲れ」**  
   「危険な操作はしないで」と言葉で指示してもプロンプト注入で突破されます。逆に毎回確認ダイアログを出すと、人間が疲れて中身を見ずに承認してしまいます。

**`LeanRein` は、これらを「圧倒的に小さな純 Go 単一バイナリ」と「数学・DB で強制される手綱（Rein）」で解決するために作られました。**

---

## 2. ハーネス・コアの責務（何をして、何をしないのか）

AI が自分で考えてツールを呼ぶ「会話ループ」自体は急速に標準化・コモディティ化しています。そのため `LeanRein` のコアは「賢い会話ループの作り込み」ではなく、**AI の外側で絶対に破らせない『統制（手綱）』** に責務を絞っています。

| `LeanRein` コアが責任を持つこと（5 つの手綱） | コアが抱え込まないこと（非責務） |
| :--- | :--- |
| **① 封じ込め**：子プロセスの直接通信・秘密読取を OS サンドボックスと内蔵プロキシで遮断する | 重いデスクトップ GUI フレームワーク（Electron / Tauri 等） |
| **② 秘密の一括保護**：API キーはハブ本体だけに置き、携帯端末側には秘密情報を一切持たせない | 各社ごとの巨大な公式 LLM SDK 依存（外部 LLM SDK **0 個**） |
| **③ 予算と枠の強制**：予約額込みの 6 階層予算とサブスク枠（95% 自動退避）を DB で厳密に止める | プロンプトの言い回しだけに頼った曖昧なアクセス制限 |
| **④ 承認疲れの解消と巻き戻し**：隔離された作業ツリー内の編集は自動許可し、1 ステップ単位でいつでも巻き戻せるようにする。公開・マージ等の重要操作だけ生体認証（WebAuthn / FaceID 等）を必須にする | 特定 1 社のモデルやクラウド環境へのロックイン |
| **⑤ 異種 AI の相互チェック**：GPT・Grok・Claude・Gemini・ローカル LLM など「異なる系列の AI 同士」で盲検レビューを行い、単一モデルの思い込みを防ぐ | 無制限のプラグイン自動更新（全拡張は毎回 SHA-256 検証・検疫） |

---

## 3. コアと UI の明確な分離（どこから繋いでも同じ統制）

`LeanRein` は **ヘッドレスな単一バイナリのコア** と **UI（操作画面・接続元）** を完全に分離しています。すべての操作元は公開 API（`/api/v1/*`）または標準 MCP（`leanrein mcp-serve`）だけでコアと通信します。

```text
  [スマホ / 軽量 Web PWA]    [CLI / SSH]    [既存 IDE (Antigravity / Claude Code 等)]    [生体認証携帯端末]
            │                    │                             │                                │
            └────────────────────┴──────────────┬──────────────┴────────────────────────────────┘
                                                ▼  同一の REST / SSE API (/api/v1/*) & MCP 契約
                   ┌────────────────────────────────────────────────────────┐
                   │        LeanRein Core（純 Go 単一バイナリ <= 30 MiB）    │
                   │  ・3 つの標準 HTTP 通信だけで大手 API + ローカル GPU 接続 │
                   │  ・OS サンドボックス / 通信プロキシ / 6 階層予算 / 査読  │
                   │  ・Lean 4 形式証明 (23 定理) + SQLite 台帳 (48 トリガ)  │
                   └────────────────────────────────────────────────────────┘
```

- **携帯端末 1 つで全資産を指揮**：端末側には端末自身の署名鍵だけを置き、API キーは一切保存しません。万一紛失してもハブ側で端末登録を 1 つ無効化するだけで漏洩資産はゼロです。
- **愛用中の IDE をそのまま多モデル化**：普段の IDE（Antigravity 等）を捨てる必要はありません。`LeanRein` を MCP サーバーとして繋ぐだけで、同じ予算上限・秘密ファイル除外・通信制限を守ったまま Grok・GPT・OpenRouter（200+ モデル）・自宅 GPU に相談やコード査読を依頼できます。

---

## 4. 小ささの約束（行数・依存・バイナリ上限）

コードが小さいこと自体をセキュリティ機能として扱い、CI ゲート（Gate 2）で上限を機械的に強制します。

- **人間の重点監査範囲**は手書きGo、SQLite DDL、組み込みWeb資産の合計15,000行以内です。各監査単位には関連ファイルを含めて2,000行の上限があります。[監査範囲と根拠](doc/Audit.md)
- **外部 LLM SDK 依存**：**`0` 個**（標準 `net/http` 約 1,000 行の 3 プロトコル `openai_compat` / `anthropic_messages` / `google_genai` のみで全主要モデルに対応）
- **配布バイナリサイズ**：**`<= 30 MiB`**（macOS / Windows / Linux 全 5 ターゲット単一実行ファイル、起動 `<= 50 ms`）
- **軽量 Web / モバイル PWA UI**：**`<= 3,000` 行・`<= 200 KB`**（コアとは API 越しに疎結合）

---

## 5. Go 版のリポジトリ構成と履歴（`v1.19.0` ／ 凍結仕様 `v0.9.5`）

### Go 版をソースから更新する場合（#204〜#210）

更新前にホストを停止し、状態ディレクトリをバックアップしてください。初回起動時に既知の旧DBを移行します。旧版のマージ記録に承認IDがないため、移行時にはマージ済みの対象と一致する既存の承認をすべて使用済みにします。再マージには新しい承認が必要です。旧版に戻す場合は更新前のバックアップも復元してください。

run の取消後も、送信前の外部操作との対応を確認できない予約は残ります。ホスト側で推論の実費を精算し、未送信を確認できた場合だけ明示的に返金してください。サンドボックスはハードリンクのある作業ツリーでの直接実行を拒否し、API の一時コピーからも該当ファイルを除外します。

### v1.19.0 組み込み API を使う CLI と GUI を正式提供

[CLI・GUI の共通設計仕様](doc/AgentHarness2026.md)は v1.17.1 で導入しました。

業務アプリからの利用は[公開API組み込みガイド](doc/Embedding.md)を参照してください。再送と承認の扱いも記載しています。

| フェーズ | 内容 | 状態 |
| :--- | :--- | :---: |
| **Phase 0** | アーキテクチャ設計凍結（`v0.9.5` SSOT）、**Lean 4 全 23 定理の機械証明（`0 sorry`）**、設定 JSON（22 項目）＋**Lean 生成オラクル JSON（516 ベクタ）**、**SQLite 完全スキーマ（51 表＋FTS 2 表・全 48 トリガ）と逆境テスト 51 項目**、日英 4 設計書同期 | **完了 (`v0.9.5`)** |
| **Phase 1–2** | **純 Go コア実装（外部 LLM SDK `0` 個・全 5 OS 単一バイナリ約 `13 MiB`・起動約 `7 ms`）**：標準 `net/http` 3 プロトコル、`Jev` 自動ルーター、異種 AI 盲検査読、端末ペアリング＆1 回限り署名チャレンジ承認、時点確定セッション分岐・Watermark SSE、`LINE#HASH` 無破壊編集、`/rewind` 巻き戻し、MIOU/Skill/記憶検疫、Antigravity Plugin、および **Lean 全 23 定理直結の HTTP `/api/v1/*` 境界網羅テスト回路** | **完了 (`v1.0.0`)** |
| **Phase 3 (`v1.2.0`)** | **コアハーネス高度化＆外部監査 全 22 Issue 完全解消（`#28`〜`#49`）**：Lean 4 定理 26 本、3 系統 Tool-Calling ＆ SQLite 永続エージェントループ、未知結果非返金アトミック精算＆永続 `Idempotency-Key`、IFC Taint 伝播・Fork 継承、`tool_overflow` 退避＆DB 事実再注入 Compaction、`hash-read`/`search`、`mcp_tool_pins` 改竄検知、`run_spans` `/trace`、70 操作ゼロドリフト Gate 5B E2E | **公開済 (`v1.2.0`)** |
| **Phase 4–5** | 超低遅延 WebRTC 音声対話チューニング（Phase 4）、Cloudflare エッジ常駐ゲートウェイ（Phase 5） | 拡張枠 |

### ディレクトリ構成（Phase 0–3 検証済みファイル）
```text
.
├── README.md / README.ja.md          # トップページ（英語 / 日本語・本ファイル）
├── ARCHITECTURE.{md,html}            # 詳細アーキテクチャ設計書 v0.9.5（日本語 MD / 単体 HTML）
├── ARCHITECTURE.en.{md,html}         # 詳細アーキテクチャ設計書 v0.9.5（英語 MD / 単体 HTML）
├── cmd/leanrein/ & assets.go         # 純 Go 単一バイナリ CLI・HTTP API サーバー・埋め込み SQL/JSON/PWA SSOT
├── internal/                         # api (42 API + 全23定理 & Red-Team), automation (Gate-0 SCM & 5資産Yank),
│                                     # capability, config, mcp, principal, profile, router, run, session,
│                                     # store (ABBA検証済), tools (HashEdit, Seatbelt, EgressProxy)
├── web/                              # 疎結合ゼロ秘密 Web/モバイル PWA (WebCrypto P-256, <= 3,000行 / 200KB)
├── spec/                             # Lean 4.36.0 形式証明（7 モジュール・23 定理）＆ 設定 JSON 生成器
├── db/schema.sql                     # SQLite 3 完全スキーマ（通常 51 表 + 日本語対応 FTS 2 表 + 48 トリガ）
├── config/default.leanrein.json      # Lean 仕様から自動生成された 22 項目の説明付き既定設定ファイル
├── ci/ & tests/                      # 改ざん保護パス一覧 (trust_core.paths)・公理監査・DB 逆境テスト 45 項目
├── examples/                         # co-located-apple-silicon/ (128GB Mac LLM) ＆ antigravity-plugin/ 同梱
└── scripts/                          # check_all_gates.sh・check_go_gates.sh・secret_store.sh・local_llms.sh
```

### Antigravity / Claude Code への MCP サーバー接続設定例（`mcp_config.json`）
```json
{
  "mcpServers": {
    "leanrein": {
      "command": "/path/to/leanrein",
      "args": ["mcp-serve", "--project", "default"],
      "env": {
        "LEANREIN_DB_PATH": "/path/to/leanrein/hub.db",
        "NO_PROXY": "127.0.0.1,localhost"
      }
    }
  }
}
```

標準入出力で `collect_run_result` を使う場合は、起動引数に `"--principal", "<メンバーID>"` を追加し、呼び出し時の `principal_id` に同じ有効なプロジェクトメンバーを指定してください。HTTP では認証した本人の ID と一致する必要があります。省略時にオーナー権限は付与されません。

SSE の再開位置は `Last-Event-ID` または `after_event_id` に非負の10進整数で指定します。両方を指定した場合は同じ値が必要です。空欄、重複、不一致、範囲外の値は HTTP 400 で拒否します。

### 手元での全自動ゲート検証（形式証明・SQLite トリガ・5 OS バイナリビルド＆単体テスト）
```bash
bash scripts/check_all_gates.sh && bash scripts/check_go_gates.sh
```

---

## 6. README の記載・更新ルール（Maintenance Policy）

`README.md` / `README.ja.md` が設計の進行とともに陳腐化・肥大化しないよう、以下の記載ルールを定め、`scripts/check_all_gates.sh`（Gate 2）で自動検査します。

1. **専門用語を抑えた「3 分で分かる玄関口」に徹する**：内部テーブルの全列名、生 SQL のテーブル／トリガ定義全文、生 JSON 全文は README に書かず、[ARCHITECTURE.md](./ARCHITECTURE.md)・[doc/LeanRein_CoreAPI_Reference.md](./doc/LeanRein_CoreAPI_Reference.md)・[db/schema.sql](./db/schema.sql)・[config/default.leanrein.json](./config/default.leanrein.json) へ委譲します（README は **220 行以内** を維持）。
2. **必須 6 章の固定**：① なぜ作るのか（課題と解決）、② コアの責務と非責務、③ コアと UI の分離、④ 行数・依存・サイズの数値上限、⑤ 最新バージョンと実装状況の正直な区分（完了 vs 未実装）、⑥ 本記載ルール、の 6 章構成を保ちます。
3. **日英トップページの完全同期**：英語版 [README.md](./README.md) と日本語版 [README.ja.md](./README.ja.md) は同じ章番号・同じ最新バージョン表記（`v0.9.5`）を保ち、どちらか片方だけの更新は CI ゲートで拒否します。
