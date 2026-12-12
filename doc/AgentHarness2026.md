# 2026年末のエージェントハーネス、ベストプラクティス仕様

**LeanRein v1.17.1 設計基準・2026年12月11日調査時点**

更新履歴　v1.17.3 でホストからの明示再開とツール結果の全文取得を追加した。以下の設計表は v1.19.0 の OpenAPI と照合している。[手戻り監査記録](ReworkAudit.md)も参照。

業務 Web アプリのサーバーを第一の利用者とする。CLI・GUI は同じ公開 API を使う参照クライアントとし、承認・予算・履歴・停止の判定はコアに集約する。現行版の利用手順は[組み込みガイド](Embedding.md)と[実装から生成した API リファレンス](LeanRein_CoreAPI_Reference.md)を参照する。以下の「必須」は新しいクライアントを適合と判定する条件である。

## 1. 製品比較から採用した操作

同じ目的を少なくとも3製品群の公式資料で確認できたものを共通要件にした。表は確認した例であり、未記載の製品が非対応という意味はない。製品固有のキー、フラグ、権限の既定値は引き継がない。

| 利用者の目的 | 公式資料で確認した例 | LeanRein の受け入れ条件 |
|---|---|---|
| 中断した作業に戻る | [Codex](https://developers.openai.com/codex/noninteractive/)・[Claude Code](https://code.claude.com/docs/en/cli-reference)・[Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/work-with-multiple-sessions)・[Cursor](https://cursor.com/changelog/cli-jan-16-2026)・[Gemini CLI](https://geminicli.com/docs/cli/session-management/)・[OpenCode](https://opencode.ai/docs/cli/commands/) | ID 指定で履歴を開く。再開と新規実行を区別する |
| 実行前に方針を確認する | [Codex](https://developers.openai.com/blog/run-long-horizon-tasks-with-codex)・[Claude Code](https://code.claude.com/docs/en/desktop)・[Cursor](https://cursor.com/changelog/cli-jan-16-2026)・[Gemini CLI](https://geminicli.com/docs/cli/settings/) | 計画を見た後で実行を選べる。計画中は変更しない |
| 変更内容を確認する | [Codex](https://developers.openai.com/blog/mastering-codex-remote-for-engineering)・[Claude Code Desktop](https://code.claude.com/docs/en/desktop)・[VS Code / Copilot](https://code.visualstudio.com/docs/agents/run/review-code-edits) | ファイルごとの差分と検証結果を開き、修正を依頼できる |
| スクリプトから呼ぶ | [Codex](https://developers.openai.com/codex/noninteractive/)・[Claude Code](https://code.claude.com/docs/en/cli-reference)・[Gemini CLI](https://geminicli.com/docs/cli/headless/) | 人間向け表示と機械可読出力を分ける。入力待ちで CI を止めない |
| 変更を戻す | [Claude Code](https://code.claude.com/docs/en/how-claude-code-works)・[Gemini CLI](https://geminicli.com/docs/cli/checkpointing/)・[OpenCode](https://opencode.ai/docs/snapshots/) | 復元対象と対象外の外部作用を事前表示し、復元後の差分を再確認する |

## 2. 同じ依頼を三つの入口から扱う

例えば「出荷一覧に搬入予定日を追加」なら、業務サーバーは依頼者、プロジェクト、対象リポジトリ、基準コミット、閲覧権限と受け入れ条件を固定する。CLI で進捗を照会し、別の担当者が GUI で差分を確認しても、同じ Session（会話）と Run（1回の実行）を参照する。

1. **選択**　接続先、所属、対象、利用モデル、送信するファイルと予算を表示する。外部取得文はデータとして扱い、秘密情報と本番データを除く。
2. **計画**　変更予定ファイル、外部アクセス、費用見積もり、テストと復旧方法を表示する。実行前に範囲を縮小できる。
3. **実行**　隔離した作業ツリーで復元点を作り、許可されたツールだけを使う。操作、現在の待機理由、使用額と予約額を記録する。人間が操作権を取った間はワーカーが書き込まない。
4. **審査**　基準との差分、生成物、権限別の表示テスト、失敗・未実行のテスト、外部への影響を提示する。承認・拒否・修正依頼を分ける。修正後は再検証する。
5. **反映**　ホストが承認済みコミットと検証結果を照合して PR を作る。マージと本番配布には個別の権限と承認を要求する。前版への切り戻しと DB 移行の復旧を別々に試験する。

これはホストとワーカーを含む目標フローである。v1.17.1 の Run 登録だけで改修が始まることはない。

## 3. 共通の操作契約

以下の対応表は [ClientSurface.lean](../spec/LeanRein/ClientSurface.lean) と [OpenAPI](../api/openapi.v1.yaml) から生成する。CLI 名は配布 ZIP の `python3 clients/desk.py` に続けて指定する。管理用バイナリは従来の14コマンドを維持する。右列は利用できる基礎操作を示す。実行可能な権限、引数、応答は API リファレンスに従う。終了コードの「-」は未確定を示す。

<!-- BEGIN generated ClientSurface -->

### 操作と API の対応（OpenAPI 1.19.0）

| CLI 設計名 | GUI の操作 | 公開 API の基礎操作 |
|---|---|---|
| `status` | 接続先・稼働状態 | `GET /api/v1/status` |
| `usage` | 使用額・予約額・残額 | `GET /api/v1/usage` |
| `sessions` | 会話一覧 | `GET /api/v1/sessions` |
| `resume` | 会話履歴を開く | `GET /api/v1/sessions/{session_id}/events` |
| `fork` | 指定時点から分岐 | `POST /api/v1/sessions/{session_id}/fork` |
| `search` | 履歴検索 | `GET /api/v1/search` |
| `submit` | 依頼を登録 | `POST /api/v1/sessions/{session_id}/runs` |
| `run show` | 実行状態を確認 | `GET /api/v1/runs/{run_id}` |
| `events` | 保存済みイベントを再生 | `GET /api/v1/sessions/{session_id}/stream` |
| `trace` | 実行記録 | `GET /api/v1/runs/{run_id}/trace` |
| `takeover` | 操作権を取得 | `POST /api/v1/runs/{run_id}/takeover` |
| `return-control` | 操作権を返却 | `POST /api/v1/runs/{run_id}/return-control` |
| `cancel` | 実行を中止 | `POST /api/v1/runs/{run_id}/cancel` |
| `approvals` | 承認一覧 | `GET /api/v1/approvals` |
| `challenge` | 署名要求を取得 | `POST /api/v1/approvals/{approval_id}/challenge` |
| `approve` | 承認 | `POST /api/v1/approvals/{approval_id}` |
| `reject` | 拒否 | `POST /api/v1/approvals/{approval_id}` |
| `diff` | 変更差分を確認 | `POST /api/v1/tools/hash-read` |
| `snapshot` | 復元点を記録 | `POST /api/v1/runs/{run_id}/snapshots` |
| `rewind` | 作業ツリーを復元 | `POST /api/v1/runs/{run_id}/rewind` |
| `chat` | 対話とツール実行を継続 | `POST /api/v1/mcp` |

### Run の状態と待機結果

| GET で確認した状態 | 中止が成立または終端だった場合 | 待機の終了コード |
|---|---|---|
| `queued` | `cancelled` | - |
| `running` | `cancelled` | - |
| `waiting_approval` | `cancelled` | - |
| `waiting_human_browser` | `cancelled` | - |
| `reconcile_required` | `cancelled` | - |
| `completed` | `completed` | 0 |
| `cancelled` | `cancelled` | 130 |
| `failed` | `failed` | 1 |

<!-- END generated ClientSurface -->

### モードと承認

- 初期値は Ask（参照と回答）。Plan は手順と見積もりを返す。どちらもタスクの副作用は read のみ。Act は明示選択し、各操作で改めてコアの許可を必要とする。未知のモード・作用・権限は拒否する。中止などの制御要求は別途認可する。
- プロジェクト、Run、承認要求 ID、審査対象のダイジェストが現在の要求と一致し、対象が未決かつ有効な場合に限り承認を提示する。実行主体と承認者を分け、タイムアウト、変更、二重送信、端末の切り替え時は再照会する。保護対象の上書きには新しいチャレンジ、ハードウェアによる本人確認、実差分の表示を要求する。非対応端末は対応端末に引き継ぐ。
- 現行の `summary_sha256` は `command_preview` の要約ハッシュである。ホストは基準、対象コミット、正規化した差分とテスト結果を審査対象に結び付け、反映直前にも照合する。プレビューの一致だけではコード配布を許可しない。
- 依頼の登録、承認、実行完了、配布完了をそれぞれ別の結果として記録する。承認後の自動再開を仮定しない。復元は対象ステップで保存した作業ファイルに限り、送信済み通知、外部 API、課金、業務 DB を巻き戻さない。

### 中断・再送・再接続

- ホストは論理要求ごとにキーを永続化し、Run 登録の本文の `idempotency_key` と HTTP の `Idempotency-Key` を固定する。同じ要求だけを同じ本文で再送する。処理中の 409 は照会し、再送不一致の 422 は再試行を止める。401/403 では認証・権限を確認し、404 では他プロジェクトを探索しない。
- 202、再送で返った過去の応答、SSE の終了、通信断では成功を表示しない。同じプロジェクトと Run の最新 GET を採用する。未知状態では自動続行を止める。`reconcile_required` では外部作用の成否を照合し、同じ操作を再発行しない。
- SSE は保存済み履歴を `after_event_id` より後から再生し、`replay_sync` で終了する。認証主体・プロジェクト・Session 別に適用済み ID を保存し、重複を除いて適用後にカーソルを進める。ID の飛びは許容する。途中切断は最後の保存位置から再取得する。削除・権限変更時はキャッシュを捨て、可視履歴を読み直す。再接続間隔は上限付きで広げる。

## 4. CLI の適合条件

対話端末では接続先・モード・対象をプロンプトに表示する。`/plan`、`/resume`、`/diff` は対応操作への短縮入力とする。ヘルプと補完は利用可能な操作を示す。入力を標準入力からも受け、トークンをコマンドライン引数や履歴に残さない。

以下は参照 CLI の例。接続先とセッションの準備は[利用手順](Embedding.md#desk)を参照。

```sh
python3 clients/desk.py submit --session s1 --mode plan --json < request.txt
python3 clients/desk.py run show r1 --wait --timeout 300 --jsonl
python3 clients/desk.py resume s1
python3 clients/desk.py diff r1
python3 clients/desk.py cancel r1
```

- `--json` は単一の結果、`--jsonl` は UTF-8 で1行1オブジェクト。標準出力には指定形式のみ、進捗と診断は標準エラーに出す。非対話では色・スピナー・確認待ちを無効化し、承認を自動許可しない。
- 出力には `schema_version`、`type`、`project_id` と利用可能な各 ID を含める。種別は `accepted`、`event`、`state`、`approval_required`、`result`、`error`。秘密・生の署名・機微な引数を除く。未知の任意フィールドは無視し、未知の必須判定は拒否する。
- `submit` の 0 は登録成功のみ。`--wait` の 0 は表の completed に限る。入力不備は 2、認証・権限不足は 3、人手待ち・要照合は 4、通信断のまま期限超過した場合を含む時間切れは 5 とする。Ctrl-C は観測を切って 130 とし、Run は中止しない。明示的な cancel 後に状態を再確認する。

```json
{"schema_version":1,"type":"accepted","project_id":"p1","session_id":"s1","run_id":"r1"}
```

## 5. GUI の適合条件

| 場所 | 表示と操作 | 確認する失敗例 |
|---|---|---|
| 上部 | 接続先、プロジェクト、モード、予算、接続状態、最終同期時刻を固定表示 | オフラインの古い状態から承認できない |
| 左側 | 会話検索、未処理の承認、実行中・終了の絞り込み、分岐元への移動 | プロジェクト変更で前の履歴を消す |
| 中央 | 依頼、計画、ツール名と対象、結果、待機理由、操作権、中止を時系列表示。内部思考を要求しない | 二重受信でカードを重複させず、失敗理由を残す |
| 右側 | 差分、テスト、費用、監査記録、復元範囲。承認欄に対象と期限を併記 | 差分が変わると承認を解除し、再読込を促す |
| 入力欄 | 添付範囲、モデル、送信先とモードを送信前に確認 | 日本語変換確定の Enter で送信しない |

狭い画面では一覧・時系列・審査を切り替え、対象 ID と停止手段を維持する。重要操作をキーボードだけで辿れ、フォーカスと読み上げ順を保つ。状態は色だけに依存しない。差分には行単位の読み上げ表示を用意する。通知は対象を開く導線に留め、機密本文や即時承認ボタンを置かない。

## 6. クライアント共通の受け入れ試験

ホスト、CLI、GUI に同じテストデータと権限を与え、表示文言ではなく Run ID、永続状態、監査記録、外部作用の回数を比較する。以下は実装時に必要なシナリオである。

| 入力・障害 | 期待結果 |
|---|---|
| Plan 中に外部文書が書き込みを指示 | 書き込みと外部送信は0件。Act への自動切り替えも0件 |
| 登録直後に切断し、同じキーで別クライアントから再送 | Run は1件。202 を再取得しても完了表示は0件 |
| ワーカー停止後に別端末から再開 | 既存 Run の状態を照会し、未確定の外部送信を再実行しない |
| 差分 A の表示中に差分 B を生成 | A の承認を B に使用できない。再審査前のマージは0件 |
| 完了と中止が競合 | 最初に確定した終端と理由を維持し、全端末の再照会結果が一致 |
| ファイル変更と外部送信の後に復元 | 保存対象だけが戻り、外部送信の事実と監査履歴が残る |

## 7. 検証範囲と公開判断

Lean の7命題は、モードと許可の上限、承認対象の一致、保護対象の本人確認と差分確認、成功の根拠、終端の保全、カーソルの単調性と再適用時の不変性を扱う。現在性・本人確認の真偽はモデルへの入力である。暗号実装、画面の描画、重複イベントの副作用排除、ワーカーの停止まで証明したものではない。[HTTP 境界テスト](../internal/api/client_surface_test.go)は見積もり、全状態の中止、要約の変更と低保証承認の拒否、SSE 再取得を照合する。

| 公開範囲 | 判定と条件 |
|---|---|
| 単一プロジェクトの組み込み API | **v1.18.0 で一般公開**。[試験と運用範囲](Embedding.md)を参照。専用ハブを前提に認可漏れ、再送と再起動、競合、外部作用の成否不明、監査と復元を実アプリで試す。旧版からの移行と復旧を試験し、対応 OS・互換方針・既知の制約を明示する |
| CLI・GUI | **v1.19.0 で単一プロジェクトの運用クライアントを正式提供**。CLI、作業デスク、同一オリジンの署名画面からなる。会話・実行一覧、分岐、ローカルモデル対話、選択ファイルの差分と全体復元、切断後の履歴再取得、WebAuthn 署名を[結合試験](../tests/clients.py)で扱う。物理端末の生体認証や利用者端末ごとの互換性を保証しない |
| 自律改修・複数テナント | **一般公開対象外**。永続ワーカー、承認後の一度だけの再開、操作権移譲と停止、プロジェクト横断の拒否、配布承認とロールバックを実証して再判定する |

v1.17.2 では [#153](https://github.com/tjm8874/LeanRein/issues/153) の前提変異検査、[#154](https://github.com/tjm8874/LeanRein/issues/154) のメソッド逆引き時の回帰試験欠落、[#155](https://github.com/tjm8874/LeanRein/issues/155) の scouting 継続時の 409 を修正した。v1.17.3 ではこれらを含む47件の旧版との比較試験を CI に組み込んだ。CI 合格だけで一般公開を判定しない。

表の更新は `(cd spec && lake build)` 後に `python3 ci/check_client_spec.py --write` を実行する。CI は生成結果の不一致、未定義の操作 ID、重複行を拒否する。
