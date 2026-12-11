# AEL 0.2.0とLean 3リポジトリへの採否

2026-12-11（米国太平洋時間）　｜　判断材料は添付3資料、4リポジトリの現行コード・Issue・PR、macOS arm64での小規模な再現試験。

**先に2件を起票する価値がある。** 自分の側では lean-verified-factory に「検証対象が外れたことを検出する」機能を置く。AEL側では、同じLeanファイルの所有者について `contract` と `check` の判定が分かれる現象を報告する。両件は独立して進められる。3リポジトリの必須CIへのAEL追加は保留する。

| 優先 | 投入先 | 具体的な変更 | 採否の理由 |
| --- | --- | --- | --- |
| 1 | lean-verified-factory | 計測対象の実ファイル集合とルールの差分をPRに出す | 現行の率による退行検査が見逃すケースを再現。両製品へ一度に展開できる |
| 1 | 0xff-ai/ael | 未対応拡張子だけを含む所有globの扱いをIssueで確認 | v0.2.0で再現。SQLやワークフローにも効く。巻末に英語案を収録 |
| 2 | LeanRein | 既存の配線ルールと証明・回帰試験を編集前に逆引きする | 既存JSONだけで20件中17件のルールが関数名から証明情報に結び付く |
| 3 | LeanSonic | Factoryの対象差分検査を最初に試す。生成ヘッダやカーネル変更に必要な検査をPRに表示 | Lean・CUDAに対するAELの所有権検査には制約がある。既存の証明・パリティ検査を活かせる |

## 1　Factoryで先に直すべき「率には出ない後退」

AELの [Issue #13](https://github.com/0xff-ai/ael/issues/13) と [PR #14](https://github.com/0xff-ai/ael/pull/14) は、除外指定の追加や所有globの縮小を設計変更としてレビューに出す。この考えを、Lean検証の対象範囲に適用する。

**実測。** Rustファイル2本に各1関数を置き、両方を生成物扱いに固定した。ソースをそのままに、重点計測対象の `critical_globs` だけを `*.rs` から `a.rs` に狭め、変更前のJSONを基準に `ratchet=True` で再計測した。

| 計測器 | 変更前 | 変更後 | 退行判定 |
| --- | --- | --- | --- |
| Factoryおよび同一内容のLeanSonic版 | 2/2、100% | 1/1、100% | PASS、違反0件 |
| LeanRein版 | 2/2、100% | 1/1、100% | PASS、違反0件 |

未検証扱いの2本でも0%のまま同じ結果だった。この試験は計測器の比較処理に限定した。生成物の真偽、各リポジトリの設定変更に必要な承認、その他のCIは独立した検査である。例えばLeanSonicでは設定自体も保護される。承認者が「この変更でどのファイルが落ちるか」を正確に把握できる点に価値がある。

**Issue案　[Gate 2] Report retained files that leave Lean coverage scope even when percentages stay flat**

- ベースと候補の両方に存在するファイルについて、重点対象からの脱落、スキャン対象からの除外、生成物扱いへの変更を別々に表示する。旧設定・新設定を同一の候補ツリーに適用した差分も出すと、コード変更と設定変更を切り分けられる。
- 率の比較は維持する。変更理由が分かるよう、対象パスと該当ルールを表示する。削除・改名と設定由来の脱落を区別し、初回はPR上の警告にする。旧ベースラインで集合情報が欠ける場合は「比較不可」とする。
- 合格条件は、上記2→1、件数を保ったA→Bの入替え、除外追加、生成物分類の変更を検出し、同じ集合を表すglobの書換えでは警告しないこと。率が改善していても対象差分を表示する。
- Factoryの既存Issue #13はGo AST起動に関する別件。AEL #13と番号が同じなので参照先を明示する。[Factory #13](https://github.com/tjm8874/lean-verified-factory/issues/13) ／ [率の比較処理](https://github.com/tjm8874/lean-verified-factory/blob/43fb819392bb77be9d7929ec07708a8cfaeb3835/scripts/measure_lean_coverage.py#L1503-L1529)

## 2　LeanReinでは編集前に「どこまで直すか」を返す

添付レポートの `ael contract` に相当する照会を既存の生成物から組み立てる。v1.15.0の配線ルールは8ファイル・20件。うち17件は9種類の `policy.*` 関数に集約でき、全17件で `policy_manifest.json` の `go_func` に一致した。残る3件は `ConsultPeer` で必要な一括処理1件と分割を禁じる2件。こちらは「必須／禁止呼出し」としてそのまま表示できる。17件は名前の対応数であり、証明済み関数が実行経路上で正しく使われたという判定ではない。

**具体例**　`internal/api/v120_routes.go` の `handleCancelRun` を編集する前に、次の情報を一緒に返す。

| 変更の影響 | 現行データから引ける項目 |
| --- | --- |
| Runの終了状態 | `policy.CanTransitionRunStatus` → `LeanRein.Bridge.fsm_run_terminal_absorbing` |
| 使用台帳の返金状態 | `policy.CanTransitionUsageState` → `LeanRein.Bridge.fsm_usage_ledger_reserved_only` |
| #134の関連検査 | `TestSSOTGuardBehavioralBoundaries/G07_UsageLedgerFSMTerminalGuard` とSQLの `usage_ledger_state_fsm_guard`。ハンドラ全体の返金テストとは範囲が異なる |

まず読取専用で1メソッドを試し、漏れた呼出し・曖昧な対応・直接の回帰試験が付いていない箇所を明示する。#134への手掛かりは現在ルールの理由文にもある。文字列から推定した関連は参考扱いとし、安定した参照が要る場合に限り生成元のLeanに識別子を足す。生成済みJSONやKCLに閾値・定理を手入力する運用は避ける。[生成元](https://github.com/tjm8874/LeanRein/blob/47a8e3839a978614f5c5a012548c7fa49311c3da/spec/LeanRein/SSOTIr.lean#L600-L636) ／ [配線規則](https://github.com/tjm8874/LeanRein/blob/47a8e3839a978614f5c5a012548c7fa49311c3da/ci/policy_wiring_rules.gen.json) ／ [証明との対応](https://github.com/tjm8874/LeanRein/blob/47a8e3839a978614f5c5a012548c7fa49311c3da/ci/policy_manifest.json) ／ [#134の検収条件](https://github.com/tjm8874/LeanRein/blob/47a8e3839a978614f5c5a012548c7fa49311c3da/ci/issue_contracts/issue_134.json)

**Goの禁止importも再検証した。** 最小のGoファイルに `github.com/openai/openai-go/v3` をimportする記述を置いた。添付案の短縮名 `packages = ["openai"]` ではstrict検査が通過した。モジュールパス `github.com/openai/openai-go` または完全な `…/v3` では `arch/forbidden-dep` を検出した。試したのは直接importで、SDKの導入やビルドは不要だった。LeanReinは既にGate 2Aで直接依存を検査しているため、追加採用の評価対象は「どのパッケージからどこを呼んでよいか」という内部境界に絞れる。[Gate 2A](https://github.com/tjm8874/LeanRein/blob/47a8e3839a978614f5c5a012548c7fa49311c3da/scripts/check_go_gates.sh#L9-L49)

## 3　LeanSonicでの適用範囲

調査時のGitツリーにLean 41本、CUDA実装26本、CUDAヘッダ16本がある。現在の `critical_globs` に合うのはRust 8本と生成ヘッダ1本。重点対象外のCUDAにも別の監査やテストがある。最初の検収は、リポジトリに残る `kernels/include/leansonic_verified.cuh` を重点対象から外したときに、PR上でファイル名と理由が見えることとする。

次に、生成ヘッダの編集ならLean生成元と再生成検査、実装カーネルの変更なら該当する静的監査・0-ULP比較・性能試験を示す。対象GPU、投機条件、実測有無を添える。添付試行の31,744 Bなど条件依存の資源制約はLean側から引用する。全カーネル共通の独立した上限としてKCLへ転記すると、設定変更時に二重管理になる。[重点対象](https://github.com/tjm8874/LeanSonic/blob/da5f0f93f17ed6a663dbe7cc0a599e68baaf3a72/ci/lean_coverage.toml) ／ [既存ゲート](https://github.com/tjm8874/LeanSonic/blob/da5f0f93f17ed6a663dbe7cc0a599e68baaf3a72/.github/workflows/ci_gates.yml) ／ [過去の手戻り分析](https://github.com/tjm8874/lean-verified-factory/blob/43fb819392bb77be9d7929ec07708a8cfaeb3835/examples/leansonic-vs-leanrein-rework-analysis.md)

## 4　AELへの提案を1件に絞る理由

添付の試行はCLI 0.1.0、拡張調査は `d33d6a6`。今回は[公式v0.2.0](https://github.com/0xff-ai/ael/releases/tag/v0.2.0)のmacOS arm64配布物のSHA-256を照合し、別の一時Gitリポジトリで実行した。既存Issue・PRを#27まで確認した範囲で、次の現象を直接扱う重複は見当たらなかった。

| 入力 | 実測結果 |
| --- | --- |
| Leanだけの簡易構成、所有指定は `spec/**` | strict検査が成功。ソース索引が空の場合に検査が省かれるため、対応済みとは判定できない |
| 同じLeanファイルに、別の所有者に属するGoファイルを追加 | `contract` はLeanの所有者を返すが、strict検査は `bind/broken-anchor` で失敗 |
| Go混在時に `.lean`、`.cu`、`.cuh`、`.yml`、`.sql` だけのディレクトリを個別指定 | 5指定とも失敗。Leanディレクトリ内にGoを1本入れるとそのglobは通る |
| ignore指定なしでLeanを `verified_by` の `impl.file` に指定 | 解決成功。ロック後の編集は `drift/verifier-modified`、削除は `bind/missing-verifier`。この使い方ではignore指定は不要 |

READMEはファイル単位の指定が言語を問わず使えると説明する。実装では所有globの検査がソース索引を参照する。まずファイル所有とAST解析の境界について期待動作を確認したい。追跡対象を無条件に全ファイルへ広げると既存の利用者にも影響するため、明示したglobだけを対象にする案が小さい。ラベルのコメント認識、Lean宣言抽出、CUDAのinclude解決、YAMLの構文解析は個別に需要を確認する。元の草案にある3言語の実装引受けと文法ライブラリの選定は、この段階では留保する。[README](https://github.com/0xff-ai/ael/blob/35b44825e80e4780a3f8f4cdb07541c476c47593/README.md#L266-L278) ／ [所有globの検査](https://github.com/0xff-ai/ael/blob/35b44825e80e4780a3f8f4cdb07541c476c47593/crates/ael-engine/src/drift/anchors.rs#L81-L119) ／ [索引対象](https://github.com/0xff-ai/ael/blob/35b44825e80e4780a3f8f4cdb07541c476c47593/crates/ael-ast/src/model.rs#L76-L84)

## 5　AEL向けIssue草案（未投稿）

**Title**　`ael contract` reports an owner for a Lean file, but `ael check` rejects the same glob in a mixed Go/Lean repo

**Environment**　AEL v0.2.0, macOS arm64, fresh Git repository, no custom ignore patterns, daemon disabled.

I’m trying to associate formal specifications with the components they describe. The README lists file-level glob bindings as language-independent. I found that adding a separately owned Go file changes whether a Lean-only glob passes validation.

**Reproduction**

1. Run `git init` and `ael init --name sample` in an empty directory. Create `spec/Foo.lean` containing `def foo := 1` and `cmd/main.go` containing `package main` and `func main() {}` on separate lines.
2. Put the following in `.ael/system.k` and stage the files with `git add .`.

```kcl
import ael
import ael.impl
import ael.ref

ael.Component("spec_core") {
    title = "Formal specification core"
    statement = "The specification core defines the contracts that guide changes to the runtime."
}
impl.Bind(ref.component("spec_core")) { owns = [impl.glob("spec/**")] }

ael.Component("app") {
    title = "Application code"
    statement = "The application component contains the Go entry point for the runtime."
}
impl.Bind(ref.component("app")) { owns = [impl.glob("cmd/**")] }
```

3. Run `ael --no-daemon contract spec/Foo.lean`. It reports owner `component.spec_core` via `spec/**` and correctly notes that boundaries are not enforced.
4. Run `ael --no-daemon check --yes --strict`. It exits 1 with ``bind/broken-anchor: component.spec_core ownership glob `spec/**` matches no indexed file``.

Removing the Go file and its component makes the check pass. Adding a Go file under `spec/` also makes the glob pass. I reproduced the same diagnostic for directories containing only CUDA sources, CUDA headers, workflow YAML or SQL. A Lean file bound separately as an explicit verifier resolves and can be locked.

**Question**　Should an explicit ownership glob be validated against eligible repository paths even when those files have no AST adapter? Ideally a tracked Lean file would satisfy the explicit glob, a genuinely empty glob would still fail in the mixed repo, and the CLI would continue to report AST boundaries as unavailable. This could preserve current unowned-file defaults for repositories with unrelated assets. If indexed-only matching is intentional, could the README and diagnostics clarify the distinction?
