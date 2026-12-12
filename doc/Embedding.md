# 業務 Web アプリに LeanRein を組み込む

業務アプリのサーバーから認証付き [公開 API v1](LeanRein_CoreAPI_Reference.md) を呼び出す。ブラウザーには業務アプリの権限で閲覧できる結果だけを返す。管理トークン、外部モデルの資格情報、SQLite ファイルをブラウザーや改修対象のリポジトリに渡さない。

## v1.19.0 で使える操作

プロジェクトごとに専用の作業ディレクトリと状態ディレクトリでハブを起動する。既定の待ち受け先はループバック。業務ユーザーの認証、所属、操作権限と Run の対応は呼び出し元で管理する。全 API にわたる複数テナントの分離は保証していない。

| 操作 | API v1 | 呼び出し側の処理 |
|---|---|---|
| 登録 | `POST /sessions/{session_id}/runs` | 本文の `prompt` と `idempotency_key` を保存し、202 で受け取る `run_id` を業務要求に結び付ける |
| 状態照会 | `GET /runs/{run_id}` | `status`、`stop_reason`、`human_takeover` を読み直す |
| 操作権 | `POST /runs/{run_id}/takeover` と `/return-control` | 返された `human_takeover` を表示する。終端状態では変更しない |
| 中止 | `POST /runs/{run_id}/cancel` | 任意の理由を `{"reason":"operator_stop"}` で渡す。既に終了した場合は元の状態と理由を返す |
| 監査 | `GET /runs/{run_id}/trace` と `GET /sessions/{session_id}/events` | 業務要求に対応する履歴を照会する |

各パスの先頭に `/api/v1` を付ける。状態照会と上記 3 つの制御操作はハブのプロジェクトに限定する。対象がなければ 404、制御のトランザクションが失敗すれば 500。操作後の 200 には、既に完了していたため変更しなかった場合も含む。

同じ変更要求の再送には同一の `Idempotency-Key` ヘッダーと同じ本文を使う。処理中の 409 では状態を確認し、再送内容の不一致を示す 422 では要求を照合する。再送で過去の結果が返ることがあるため、最新状態が必要なときは GET で確認する。

## 改修を業務に反映するまで

たとえば利用者が「出荷一覧に搬入予定日を追加」と依頼した場合、業務サーバーは対象リポジトリ、基準コミット、受け入れ条件を記録する。開発用の隔離された作業ツリーで変更案を作り、業務データを匿名化したテストと権限別の表示テストを実行する。承認者には実際の差分とテスト結果を表示する。差分が変わったら再承認し、承認したコミットだけを別の配布処理で反映する。直前の配布版と復元手順を保管する。

この流れはホスト側の設計例である。現版の 202 は Run の登録を示す。自律実行ワーカー、承認後の自動再開、本番への自動反映は含まない。推論の単発呼び出しには MCP の `consult_peer` を利用できる。イベントの SSE は保存済み履歴の再生後に終了する。エージェントに本番の書込権限や自己承認権限を与えない。

今後のクライアント設計と公開条件は[2026年末のエージェントハーネス、ベストプラクティス仕様](AgentHarness2026.md)を参照する。

## v1.17.3 の変更と移行時の注意

- 承認待ちにする前に対象 Run に承認要求を作る。`POST /api/v1/runs/{run_id}/step` の `obs` に `NeedsApproval: true`、`BudgetOK: true` と `approval_id` を指定する。ホスト側にも ID を保存する。承認決定後に同じ Run の `obs` に `resume_approval_id` と `BudgetOK: true` を指定して1回だけ進める。未承認・不一致・人間の操作中・重複再開は 409。旧版で承認 ID を記録していない待機 Run は事前に解消する。外部作用の結果が不明な場合は照合してから新規依頼を判断する。
- `POST /api/v1/mcp/verify-pins` で初見ツールの既定動作が拒否に変わる。ホスト管理者が内容を確認後に管理トークンで `approve_new: true` を明示する。既存の登録内容と異なる定義は引き続き拒否する。
- セッションへのイベント追加で4,096バイトを超える `tool_result` は全文を退避する。追加応答に `artifact_id`、履歴に要約が入る。ホストは管理トークンで `GET /api/v1/artifacts/{artifact_id}` を呼び、`text` と `sha256` を取得する。元イベントの削除後、別プロジェクト、破損ファイル、旧版で参照が未記録のファイルは取得できない。元ファイルの物理消去と保存期限は別途管理する。
- 管理者が `obs.canary_score_bps` に0〜10,000の品質採点を指定すると、同じプロジェクトの最新の判定を `GET /api/v1/status` の `model_regression_suspected` に反映する。設定値未満で真、設定値以上で偽。採点の実施はホスト側の責任となる。

詳しい判定範囲と試験方法は[手戻り監査記録](ReworkAudit.md)を参照する。

## v1.18.0 の一般公開範囲

API v1 のうち、単一の業務サーバーが専用ハブで行う Run 登録、状態・履歴・監査照会、明示的な制御、署名後の再開を一般公開する。1.x では既存の必須入力、応答の意味、終端状態を維持する。任意項目の追加は許容し、権限や状態の未知値は安全側で止める。本番の基準環境は Linux amd64。ほかの4配布先はビルド確認、macOS arm64 は API 実機試験を含む。macOS の Seatbelt と Windows の隔離は個別に適格性を確認する。

[Python 3.11 以上の組み込み例](../clients/hub.py)を既存の WSGI アプリにマウントできる。以下はリポジトリのルートからインポートする場合の例。

```python
from clients.hub import Hub, application
from pathlib import Path
import os

hub = Hub(os.environ["LEANREIN_URL"], "shipping",
          Path(os.environ["LEANREIN_TOKEN_FILE"]).read_text())
request_change = application(hub, lambda env: env.get("REMOTE_USER"))
```

認証ミドルウェアで REMOTE_USER を確定し、操作権限、CSRF、入力制限を確認してから呼び出す。ブラウザーの場合は固定の許可 Origin を WSGI の leanrein.trusted_origin に設定する。ヘッダーから転記しない。サーバー側の受付番号を先に永続化し、同じ利用者が同じ本文で再送する。例は JSON の POST で `{"ticket":"shipment-84","prompt":"出荷一覧に搬入予定日を追加"}` を受け、Run ID・現在の状態・操作権だけを返す。入力や履歴は専用ハブ内で共有される。別の機密区分には別のハブを用意する。

見積もりは再送記録を消費しない。処理中の409は既存の処理を照合する。外部への送信後に応答を失った場合は outbox と相手先の受付記録を照合する。リース失効後の一意性には相手先でも同じ業務キーでの重複排除が必要。無条件の再送をしない。

### 更新と復旧

1. 新規受付とワーカーを停止し、未確定の送信、承認待ち、Run ID を記録する。ハブを停止する。
2. 状態ディレクトリ全体と作業ツリーの Git オブジェクト、設定、ホスト側の対応表を一組で隔離保管し、旧バイナリを残す。トークンを含むバックアップは管理者専用とする。
3. 同じプロジェクトで新版を起動し、既存 ID、監査履歴、権限と残予算を照合する。短期トークンを再発行する。
4. 切り戻し時は停止後に新版の状態を退避し、保存した一組と旧バイナリで起動する。バックアップ以降の業務受付と外部作用を照合してから受付を再開する。作業ファイルの rewind は DB 復旧を兼ねない。

v1.19.0 からの更新では、起動時に外部送信のトリガーを同一トランザクション内で更新する。旧定義の SHA-256 と移行後のスキーマ全体を照合する。更新済み DB に旧バイナリを接続せず、切り戻しには手順 2 のバックアップを使う。

`peer_dispatch` の送信先、プロジェクト、コネクター、Run、監査用 Run ID、要求ハッシュは登録後に差し替えられない。外部送信の許可を取り消した後も、既に送信した同じ要求の結果は記録できる。

[結合試験](../tests/embedding.py) は v1.17.3、v1.18.0、v1.19.0 のデータで更新・旧版復帰、認証拒否、同一受付の再送、強制終了後のリース保持と別ワーカーの重複取得拒否、Git 復元を検査する。外部受信側は試験用の記録ファイルで代替する。

<a id="desk"></a>
## v1.19.0 の運用クライアント

[配布 ZIP](https://github.com/tjm8874/LeanRein/releases/download/v1.19.0/leanrein-clients-v1.19.0.zip) を改修対象と別の場所に展開する。Python 3.11 以上の標準ライブラリを使う。業務アプリのバックエンドには引き続き API v1 を直接組み込める。Go 製の管理 CLI、署名用の組み込み PWA、外付けの対話 CLI と作業デスクは同じハブを利用する。

### 接続と依頼

1. 作業対象の専用 Git リポジトリで `leanrein serve --project shipping --addr localhost:8765` を起動する。WebAuthn 利用時は最初から localhost に固定し、ポートとホスト表記を変えない。
2. ホストで管理トークンを使い `POST /api/v1/auth/session` に登録済みの担当者 ID と短い有効期限を指定する。返された session_token を操作端末の本人だけが読めるファイルに保存する。Windows は ACL、Unix は 0600 で管理する。トークンを起動引数、ログ、作業ツリーに残さない。
3. 展開先で以下を実行する。作業デスクはループバックの一時ポートで起動する。表示される専用リンクは権限を持つので共有しない。専用リンクから開き直すと再接続できる。終了は端末の Ctrl-C で行う。

```sh
export LEANREIN_URL=http://localhost:8765
export LEANREIN_PROJECT=shipping
export LEANREIN_TOKEN_FILE="$HOME/.config/leanrein/shipping.session"
python3 clients/desk.py sessions --json
python3 clients/desk.py shell
python3 clients/desk.py gui
```

| 目的 | 操作 |
|---|---|
| 計画と対話 | `chat --mode plan` に標準入力で計画の依頼を渡す。GUI は Plan を選ぶ。Ask と Plan は MCP の consult_peer を使い、直近12件までの会話をローカルの local-qwen4 に渡す。モデルの返答はデータとして保存し、実行しない。モデル未起動時にクラウドへ切り替えない |
| 登録 | `submit --mode plan --json` は見積もりのみ。登録は `submit --mode act --key shipment-84 --json` に依頼を標準入力で渡す。応答不明時は本文、Session とキーを変えずに照合する。Act はホストへの登録であり、テストや配布を開始しない |
| 観測 | `run show ID --wait --timeout 300 --jsonl`、`trace ID`、`events SESSION --after 7 --jsonl`。CLI は replay_sync まで受けたカーソルを返す。業務アプリが適用後に保存する。GUI は再同期のたびに先頭から可視履歴を再構築する。モデル呼び出し、承認、書き込みは自動再送しない |
| 会話 | `resume SESSION`、`fork SESSION --after EVENT --child NEW_ID`、`search` は検索語を標準入力で受ける。対話端末では /plan、/resume、/diff、/sessions、/quit を使える |
| 操作権 | `takeover ID`、`return-control ID`、`cancel ID` は操作後に最新状態を読み直す。操作権の移動を外部の実行プロセスに反映するのはホストの責任 |
| 変更の確認 | `snapshot ID --step 1 --file src/orders.py` で Git の復元点と選択ファイルの比較用原文を保存する。`diff ID --step 1 --json` で変更行と review を得る。`rewind ID --step 1 --confirm REVIEW` の直前に再比較し、コアも expected_tree_sha の不一致を復元前に拒否する |
| 承認 | `approvals` で ID、Run、対象、期限と要約ハッシュを照合する。`challenge ID --device DEVICE` の signing_message を登録済み端末で署名する。通常の `approve ID --device DEVICE --confirm SHA` には challenge_id と signature_hex の JSON を標準入力で渡す。`reject ID --confirm SHA` は拒否する。高リスク承認は終了コード4で署名画面へ引き継ぐ |

選択ファイルごとに `POST /api/v1/tools/hash-read` に `plain_text: true` を指定し、1 回の取得で本文と SHA-256 を照合する。保存前と保存後にそれぞれ取得する。選択したファイルが削除された場合、ハブが `404` と `code: file_missing` を返したときだけ `/dev/null` への削除差分を表示する。空ファイルの再作成でも確認 ID は変わる。認証・通信・読み取りに失敗したときは再確認する。従来の行タグ付き取得は引き続き利用できる。新しいクライアントの差分確認には同じ版のハブを使う。

**復元前に他の書き込みを止める。** 選択差分は 1〜12 件、各 512 KiB までの UTF-8 テキストに限る。比較用原文は本人専用の `~/.leanrein-desk` または LEANREIN_STATE に置く。接続先・プロジェクト・短期トークンごとに分離し、利用後に削除する。期限切れや再発行後は同じ比較原文を開けない。復元対象は Git スナップショット全体であり、選択ファイル以外の未保存の作業も失い得る。外部システム、業務 DB、料金の取り消しは別途行う。

### WebAuthn 署名

管理者は信頼できる端末に限って `POST /api/v1/devices/enroll` を使い登録コードを発行する。保護対象変更では smartphone_pwa または biometric_wearable、biometric_capable と visual_diff_capable の両方が必要。署名画面で短期トークンとコードを入力し Pair WebAuthn を選ぶ。次回は登録済みの Authenticator ID を選択欄に入力する。ES256、本人確認、増加する署名カウンターをサポートする端末を用いる。

保護対象の場合はホストが固定した基準・対象コミットの `git diff --no-ext-diff --binary BASE..HEAD` の結果を改変せずファイルで選択する。初回の Sign で内容を確認し、もう一度 Sign を選ぶ。画面はコミット範囲と差分の SHA-256 を要求と照合し、不一致を拒否する。汎用の選択ファイル差分を配布承認に流用しない。ホストは承認対象のコミットと検証結果を配布直前にも再確認する。

[実ブラウザー試験](../tests/browser/desk.cjs) は Chrome の仮想認証器を使用する。物理デバイスの種類や生体情報の真偽は検証していない。対応端末での実機確認と登録者の本人確認は導入先で行う。未対応の署名を低保証方式に置き換えない。
