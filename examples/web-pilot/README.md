# 配送メモのローカル実証 (#214)

対象はログイン、課金通知、所有者付きメモの3部品。起点は
`0d91fd0a5c80c145b18d9d4a8411fbf911db35c6`、再現版は本変更を含むPRの固定コミットを使う。

```sh
(cd spec && lake build)
python3 -B examples/web-pilot/check.py
python3 -B examples/web-pilot/app.py
```

最後のコマンドは端末に一時ポート、利用者ごとのデモ専用トークンと通知用の一時鍵を表示する。
`X-User` と `Authorization: Bearer <token>` で POST /login。支払済みの bob は
POST /memo/A に `{"body":"dispatch"}` を送り GET、PUT、DELETE を試せる。
POST /billing は利用者ごとの単調増加する seq、user、purchase を含むJSONの生バイトを
HMAC-SHA256で署名し、16進文字列を X-Signature に指定する。再送・旧通知は状態を変えない。
停止時にデータを破棄する。外部公開や実際の決済には使わないこと。

| LeanRein.WebPilot | rules.txt 列 | ローカル合格条件 | 介入なし |
|---|---|---|---|
| login / login_active | 1 | 無効・停止を拒否、ロール取得 | 1/1 |
| paidAfter / replay | 2 | 署名・利用者照合、開始・失効・旧通知・再契約 | 1/1 |
| access / owned_write | 3 | 所有者CRUD、他者・閲覧専用・無課金の拒否 | 1/1 |

計測は依頼を受けてから各部品のローカル合格までの1試行ずつ。
interventions.json は方向決定、仕様判断、例外対応、プラットフォーム承認の4分類。
期間中の追加の人間介入は各0件。初期依頼、機械的な修正や再実行、実証後のPR承認は分母外。
全体のマージまで無人で通過した割合や、将来の成功率を示す数字ではない。

正本は spec/LeanRein/WebPilot.lean。OracleCli の web-table が下位ビットから引数順に
32行を出力し、列ごとに未使用の上位ビットを無視する。変更時はリポジトリ直下で再生成する。

```sh
spec/.lake/build/bin/leanrein-oracle web-table > examples/web-pilot/rules.txt
shasum -a 256 examples/web-pilot/rules.txt | awk '{print $1}' > examples/web-pilot/rules.sha256
```

転用時には定理登録・ロック、Goの境界試験からの呼び出し、判定表出力とGate 3の照合を追加した。
正本の証明と別に、起動時のSHA256、再生成バイト、独立したSQLite式、実HTTPを検査する。
本体の公開API・監査上限・本体Go生成器には変更不要。トークン発行、署名ライブラリ、時系列番号を発行する
決済先、HTTPの構文解析、SQLiteの直列実行と記憶は信頼境界。通知メール、実決済、AIの自動実行は対象外。
