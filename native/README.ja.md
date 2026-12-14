# LeanRein v2.0.2

[English](README.md) · [OpenAPI 3.1](openapi.v2.json) · [配布ファイル](https://github.com/tjm8874/LeanRein/releases/tag/v2.0.2) · [依存コードと検証範囲](DEPENDENCIES.md)

LeanRein は、業務アプリから AI に仕事を依頼し、回答と費用を追跡するためのエージェントハーネスです。実行管理、HTTP、モデルとの通信、予算の判定を Lean 4 で実装しました。状態は LeanSQLite を通じて SQLite に保存します。

初めて使う方は、起動して回答を受け取るところまで順に進めてください。以降は取消、再起動、請求の照合が必要になったときに参照できます。

**Go 版から移行する方へ**　v2 は Linux amd64 向けの新しい API です。v1 の DB は読み込みません。従来の72操作、GUI、MCP、クラウド事業者別の接続機能が必要なアプリには [Go 版 v1.19.0](https://github.com/tjm8874/LeanRein/releases/tag/v1.19.0) を残しています。両版は別のポートと保存先で併用できます。

**v2.0.1 から更新する方へ**　DB の形式は変わりません。サービスを停止し、保存先をバックアップしてから実行ファイルを交換します。以前の版で単価を指定していた場合は、単価換算で精算された金額を事業者の請求記録と照合してください。過去の精算額は自動で書き換えません。

**v2.0.0 から更新する方へ**　サービスを停止し、保存先をディレクトリごとバックアップしてください。初回起動時に台帳の支出と予約額を集計し、DB を形式2に移行します。以後は呼び出しの記録と集計を同時に更新し、起動時に全件の合計と照合します。移行後の DB は v2.0.0 では開けません。旧版に戻す場合は更新前のバックアップが必要です。更新後に発生した請求は別途確認してください。

## Linux で起動する

同じホストまたは VM に、OpenAI 互換の `POST /v1/chat/completions` を提供するモデルサーバーを用意します。以下では接続先を `127.0.0.1:8081`、モデル名を `local-model` とします。実際の値に置き換えてください。配布物にモデルは含まれません。

```sh
set -eu
umask 077
base=https://github.com/tjm8874/LeanRein/releases/download/v2.0.2
file=leanrein-v2.0.2-linux-amd64.tar.gz
curl -fLO "$base/$file"
curl -fLO "$base/SHA256SUMS.txt"
grep -F "  $file" SHA256SUMS.txt | sha256sum --check -
mkdir leanrein-v2
tar -xzf "$file" -C leanrein-v2
cd leanrein-v2
./leanrein version
./leanrein serve --state "$HOME/leanrein-v2-state" --port 8080 \
  --provider-port 8081 --model local-model \
  --budget-micro-usd 1000000 --reserve-micro-usd 10000
```

`LISTEN 127.0.0.1:8080` が表示されると受付を開始します。ポートを自動で選ぶ場合は `--port 0` を使います。モデル側で認証が必要なら、起動環境から `LEANREIN_PROVIDER_TOKEN` を渡します。外部のクラウドに接続する場合は、運用者が管理するローカルの中継サービスで TLS と接続先を管理してください。

初めて保存先を作ったときは、最初の依頼を送る前に別のターミナルで `sync -f "$HOME/leanrein-v2-state"` を実行し、成功を確認してください。保存先を変更した場合はそのパスを指定します。作成直後に VM が強制停止すると、認証ファイルが失われるおそれがあります。

保存先は専用の空ディレクトリか、まだ存在しないディレクトリを指定します。権限はディレクトリが `0700`、認証ファイルが `0600` です。利用者ごとに隔離した環境を用意してください。1つの保存先につき起動できるのは1プロセスです。

## 回答を逐次受け取る

別のターミナルで実行します。ここでは `curl` と、実行 ID を取り出すために `jq` を使います。認証情報は標準入力から渡します。

```sh
state="$HOME/leanrein-v2-state"
url=http://127.0.0.1:8080/api/v2
rein_api() {
  printf 'Authorization: Bearer %s\n' "$(cat "$state/api.token")" |
    curl -fsS -H @- "$@"
}
rein_api "$url"
id=$(rein_api -H 'Content-Type: application/json' \
  --data '{"idempotency_key":"demo-001","prompt":"納品予定を確認してください。","context":{"delivery":"12月20日"}}' \
  "$url/runs" | jq -er .run_id)
rein_api -N "$url/runs/$id/events"
rein_api "$url/runs/$id"
rein_api "$url/budget"
```

同じ依頼の再送には同じ `idempotency_key` を使います。初回の応答は HTTP 202、同じ依頼の再送は現在の状態を含む HTTP 200 です。同じキーで本文や参照データを変えると HTTP 409 になります。新しい実行には新しいキーが必要です。

`context` は任意です。値を渡すと、AI は `lookup_context` で指定されたキーの値を参照できます。初回に送るのはキーの一覧で、参照要求が許可されると、選んだ値を次の呼び出しで送ります。モデルに渡してよい情報だけを登録してください。ファイル操作や任意のコマンド実行は提供しません。

## 実行を取り消す、または配信を再開する

```sh
rein_api -H 'Content-Type: application/json' --data '{}' "$url/runs/$id/cancel"
rein_api -N -H 'Last-Event-ID: 2' "$url/runs/$id/events"
```

イベント配信には SSE を使います。クライアントは `delta` の `text` を順に連結し、`terminal` で読み終えます。表示を閉じても AI の実行は続きます。途中で止めるときは `cancel` を呼びます。切断後は、受け取った最後のイベント番号を `Last-Event-ID` に入れて再接続してください。例の `2` は実際の番号に置き換えます。

| 操作 | 用途 |
| --- | --- |
| `GET /healthz` | 認証なしで版を確認 |
| `GET /api/v2` | モデル、上限、単価、利用可能なツールを確認 |
| `GET /api/v2/budget` | 累計支出、予約、残額、超過分を確認 |
| `GET /api/v2/runs` | 新しい順に最大100件。続きは `?before=` に `next_before` の値を指定 |
| `POST /api/v2/runs` | 1回分を予約して開始 |
| `GET /api/v2/runs/{id}` | 部分回答、終了理由、モデル呼び出しごとの記録を確認 |
| `GET /api/v2/runs/{id}/events` | 保存済みの履歴に続けて新しいイベントを受信 |
| `POST /api/v2/runs/{id}/cancel` | 実行を取り消す。終了後に呼んでも結果は維持 |
| `POST /api/v2/runs/{id}/reconcile` | 運用者が未確定の請求を精算 |

## 再起動後に請求を確認する

1マイクロドルは100万分の1米ドルです。上の起動例では総予算が1米ドル、モデル呼び出し1回の予約が0.01米ドルです。予算は保存先ごとに累計し、日付や再起動でリセットしません。

```mermaid
flowchart TD
    A[依頼を受理] --> B{1回分を予約できるか}
    B -->|いいえ| C[追加の送信を止める]
    B -->|はい| D[送信の開始を記録してモデルを呼ぶ]
    D --> E[受信した断片を保存して配信]
    E --> F{請求額が確定したか}
    F -->|はい| G[実額で精算]
    G -->|許可したツールを使う| B
    G -->|回答が完了| H[終了]
    F -->|いいえ| I[予約を維持して照合を待つ]
    I --> J[領収記録に基づき運用者が精算]
```

- 支出と予約に次の予約額を加えた値が上限を超えると、送信を止めます。事業者の請求額が見積もりを超えたときは実額で精算し、超過分を `over_limit_micro_usd` に表示します。予約だけで事業者の請求額を制限することはできません。
- 正常な最終応答の `usage.cost_micro_usd` または米ドル建ての `usage.cost` を使います。両方ある場合は換算額の一致が必要です。単価だけが分かる場合は `--input-micro-usd-per-ktok` と `--output-micro-usd-per-ktok` を両方指定します。各単価は1,000トークン当たりで、合計の端数は呼び出しごとに切り上げます。無料と確認できた場合は両方に `0` を指定できます。
- 同じ応答の途中で金額が省略されても、次に明示された累計額がそれ以前の報告額を下回ると `invalid_usage` として照合を待ちます。途中の金額を最終請求として使うことはありません。
- 最終の `usage` に金額がなく、単価換算後の金額が同じ応答で最後に明示された累計額を下回る場合は、予約を維持して照合を待ちます。たとえば明示された累計額が100マイクロ米ドルの場合、切り上げ後の換算額が99なら保留し、100以上なら換算額で精算します。
- 送信前の失敗では予約を戻します。送信後に請求額を確認できない場合は `reconcile_required` のまま予約を維持します。回答が完成していても請求だけが未確定のことがあります。
- 再起動時は未完了の実行を `interrupted` とし、送信済みの可能性がある依頼を自動で再送しません。受信済みの部分は読み直せます。取消により接続を閉じても、事業者の処理や課金まで止まったとは限りません。

`rein_api "$url/runs?pending=1"` で未確定分を確認します。事業者の記録を確認した運用者だけが、次の金額、実行 ID、領収番号を実際の値に置き換えて精算します。通常のアプリに `operator.token` を渡さないでください。

```sh
printf 'Authorization: Bearer %s\n' "$(cat "$state/operator.token")" |
  curl -fsS -H @- -H 'Content-Type: application/json' \
  --data '{"cost_micro_usd":42,"reference":"receipt-001"}' "$url/runs/$id/reconcile"
```

同じ精算の再送は1回分として処理します。別の実行による領収番号の再利用や金額の変更は拒否します。`settlement_in_progress` が返った場合は通信処理の終了を待ち、実行の状態を再取得してください。

## 運用条件と再現手順

`--max-active` は同時実行数で既定4、最大16です。`--max-steps` は1実行当たりの呼び出し回数で既定4、最大8です。`--max-tokens` は1回当たりの出力上限で既定512、`--timeout-ms` は各呼び出しの制限時間で既定120,000ミリ秒です。リクエスト本文は128 KiB、プロンプトは32 KiB までです。

プロンプト、参照データ、出力、認証情報は保存先に平文で残ります。バックアップはサービスを止め、保存先全体を一緒に保護してください。一部のファイルが失われた場合は起動を拒否します。整合したバックアップから保存先全体を復元し、未確定分を照合してください。

[ビルドと再現手順](https://github.com/tjm8874/LeanRein/blob/v2.0.2/native/README.md#reproduce-the-build) · [Go 版との比較](https://github.com/tjm8874/LeanRein/blob/v2.0.2/native/comparison/README.md) · [不具合の報告](https://github.com/tjm8874/LeanRein/issues)

報告には版、OS、終了理由と、架空の入力で再現する手順を添えてください。認証情報、業務データ、実際の DB は添付しないでください。
