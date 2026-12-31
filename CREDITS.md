# Credits & Clean-Room Provenance

`LeanRein` is an independent, clean-room specification and implementation in the formally verified `Lean*` family (alongside [`LeanSonic`](https://github.com/tjm8874/LeanSonic)).

**No source code was copied from any external repository.** Non-permissive, source-available, and copyleft codebases — specifically including `charmbracelet/crush` (`FSL-1.1-MIT`) and `hashicorp/go-plugin` (`MPL-2.0`) — were strictly excluded from code inspection, copying, and dependency trees.

We acknowledge the following public standards, papers, and permissively licensed open-source projects whose public documentation and architectural concepts informed `LeanRein`'s design:

## Public Standards & Protocols

- **Model Context Protocol (MCP)** (`2026-07-28` / `2025-11-25` Streamable HTTP & stdio specifications)
  - URL: https://modelcontextprotocol.io
  - Active Phase 1 Go SDK dependency: `github.com/modelcontextprotocol/go-sdk` `v1.9.1` (MIT License)
- **W3C Web Authentication (WebAuthn) Level 3** (User Verification & 1-time cryptographic challenge assertions)
  - URL: https://www.w3.org/TR/webauthn-3/
- **Open Responses / Agent2Agent (A2A) / Agent Client Protocol (ACP)** public wire specifications
  - Referenced solely via public protocol documentation for interoperability across multi-vendor LLM endpoints and unmodified official CLI harnesses.
- **AgentDojo** (ETH Zurich / public benchmark paper on prompt-injection evaluation and tool taint separation)
  - Reference: Debenedetti et al., *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (2024).

## Permissive Pure-Go Ecosystem Libraries (Planned Phase 1–3 Runtime Dependencies)

- **`modernc.org/sqlite`** — Pure-Go (`CGO_ENABLED=0`) SQLite 3 translation
  - URL: https://gitlab.com/cznic/sqlite
  - License: BSD-3-Clause
- **`github.com/ncruces/go-sqlite3`** — Pure-Go (`wasm2go`) SQLite 3 driver & `ext/fts5` trigram extension
  - URL: https://github.com/ncruces/go-sqlite3
  - License: MIT License
- **`github.com/tetratelabs/wazero`** — Zero-dependency pure-Go WebAssembly runtime (`WithCloseOnContextDone` bounded plugin hooks)
  - URL: https://github.com/tetratelabs/wazero
  - License: Apache-2.0
- **Deterministic Replay Injection (`DeterminismEnv`)**
  - Architectural inspiration from public deterministic workflow replay principles (e.g., `temporalio` MIT documentation), implemented independently without external workflow server dependencies.
- **`kitproj/go2lean`** (`v0.5.0`, commit `c9bef6220044e909f6f7777508e55ddcbb07c7ae`) — CI-only Go-to-Lean 4 formal verification translator & `Go2Lean` Lean library (not linked into the runtime Go binary)
  - URL: https://github.com/kitproj/go2lean
  - License: MIT License

## Formal Verification & Conformance Research Attributions (Clean-Room Concepts Only)

- **Veil** (*Veil: Multi-Modal Verification of Distributed Protocols*, VERSE Lab, CAV 2025, Apache-2.0, https://github.com/verse-lab/veil) — Inspired Lean 4 stateful transition & invariant verification structure.
- **LeanMachines** (`lean-machines-central/lean-machines`, Apache-2.0, https://github.com/lean-machines-central/lean-machines) — Inspired event-driven stepwise refinement and trace-level conservation proofs in `spec/LeanRein/StatefulConformance.lean`.
- **Plausible** (`leanprover-community/plausible`, Apache-2.0, https://github.com/leanprover-community/plausible) — Inspired property-based seeded trace differential testing in `ci/check_stateful_conformance.py`.
- **SeQLean** (Siddhartha Gadgil et al., *SeQLean: Verifying SQL queries using Lean*, `arXiv:2611.33181`, 2026) & **`ufmg-smite/lean-smt`** (Apache-2.0, https://github.com/ufmg-smite/lean-smt) — Inspired finite relational algebra SQL query equivalence modeling in `spec/LeanRein/RelationalSqlSpec.lean`.
- **Quint / `quint-connect`** (`quint-co/quint`, `quint-co/quint-connect`, Apache-2.0) — Inspired ITF (Informal Trace Format) JSON trace emission (`itf-trace-batch`) and direct Go `internal/store` DST conformance replay (`#145`).
- **`PierreSenellart/provenance-lean`** (MIT License, https://github.com/PierreSenellart/provenance-lean) — Inspired `monus` semiring / subtraction conservation proofs across multi-table materialized balances in `spec/LeanRein/RelationalSqlSpec.lean` (`#145`).
- **SQLancer** (`sqlancer/sqlancer`, MIT License), **`SJTU-IPADS/SQLSolver`** (Apache-2.0), & **`cvc5` Tables/Relations/Nullable Sorts** (`cvc5`, BSD-3-Clause) — Inspired TLP (Ternary Logic Partitioning) three-valued `NULL` checks and `NOT INDEXED` partial-index equivalence verification in `ci/check_stateful_conformance.py` (`#145`).
- **DFAH (Determinism-Faithfulness Assurance Harness)** (Khatchadourian, *Replayable Financial Agents: A Determinism-Faithfulness Assurance Harness for Tool-Using LLM Agents*, `arXiv:2601.15322`, 2026) — Clean-room methodological inspiration for separating replay audit metrics into Decision Reproducibility, Trajectory Match (set vs. sequence), and Evidence-Conditioned Faithfulness gated by deterministic configuration fingerprints (`spec/LeanRein/ReplayAudit.lean`, `scripts/grade_replay_audit.py`, `#168`).
- **Porcupine** (`anishathalye/porcupine`, MIT License, https://github.com/anishathalye/porcupine) & **FizzBee** (`fizzbee-io/fizzbee`, Apache-2.0, https://github.com/fizzbee-io/fizzbee) — Clean-room conceptual inspiration for Wing-Gong memoized linearizability checking and concurrent operation history conformance against sequential Lean transition models (`internal/store/linearizability_conformance_test.go`, `#175`).
- **SQLution** (`arXiv:2611.28516`, 2026), **QED** (`qed-solver/parser`, MIT License), **WeTune** (`ipads-lab/wetune`, Apache-2.0), & **SQLRight** (`psu-security-universe/sqlright`, MIT License) — Clean-room methodological inspiration for bounded SQL keyset pagination order-equivalence proofs, counterexample verification, and tie-break / NULL / partial-index differential fuzzing (`spec/LeanRein/RelationalSqlSpec.lean`, `tests/sqlite_adversarial_test.py`, `#175`).
- **[Conformance Testing of Relational DBMS Against SQL Specifications](https://arxiv.org/abs/2406.09469)** (Shuang Liu et al., 2024) inspired the use of independent reference semantics in #198. The Lean model and the Go tests for SQLite statement rollback were written independently. No research code was copied.

- The Go Authors, [testing/synctest](https://pkg.go.dev/testing/synctest) (BSD-3-Clause). Virtual clock and quiescence testing pattern for #213. No source copied.

### MCP and session replay validation

- Issue #221 proposed role-specific input checks and negative controls inspired by [ToFu](https://arxiv.org/abs/2610.13651), [MCPShield](https://arxiv.org/abs/2604.05969), [VeGo and Anti-VeGo](https://arxiv.org/abs/2608.22630) by Tina Massoudi and Christopher Dutchyn, and [Sandlock](https://arxiv.org/abs/2605.26298) by Cong Wang and Yusheng Zheng.
- Issue #223 proposed continuous trace checking after [Lean Mean Tracing Machines](https://arxiv.org/abs/2612.24719) by Heidi Howard, Chris Jensen, Amaury Chamayou and Edward Ashton, and checker mutations after [FuzzTLA](https://arxiv.org/abs/2612.06013) by Igor Konnov. Protocol references include [MCP conformance](https://github.com/modelcontextprotocol/conformance) and the [Go SDK](https://github.com/modelcontextprotocol/go-sdk).

The checks are original implementations based on the issue descriptions. No third-party research code was copied.

### Nullable fork boundaries (#226)

The issue draws on Wilmer Ricciotti and James Cheney, [A Formalization of SQL with Nulls](https://arxiv.org/abs/2003.11331), and Helen Sternbach and Sara Cohen, [How Can We Shrink the Family of Test Databases?](https://arxiv.org/abs/2609.16218) (CC BY 4.0). The NULL/zero/one cases and proofs were independently implemented from the issue.

### Tool admission, effect records and composition

The following design references were supplied in the issues. Lean definitions, Go integration, Python tooling and trace fixtures are original.

- #228 adapts the SOP equivalence and differential testing approach from Shao et al., [AI Agent Governance with Formal Verification](https://arxiv.org/abs/2612.19882).
- #229 draws on Creadore, [From Proposal to Verified Effect](https://arxiv.org/abs/2610.00015), for separate dispatch, read-back, reconciliation and promotion evidence.
- #231 uses equivalent input transformations inspired by Ce Lyu et al., [A Set-Theoretic Approach to Detecting Logic Bugs in DBMS Inner Join Optimizations](https://arxiv.org/abs/2606.23294). The parent ID renamings are specific to LeanRein.
- #232 adapts action separation and protocol composition testing from [AgentRFC](https://arxiv.org/abs/2603.23801) and the state coverage method from [StateLens](https://arxiv.org/abs/2609.24550) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). LeanRein uses four deterministic SQLite observations and a separate key binding.

### Transaction histories and SQL boundaries

These adaptations use design references supplied with the issues. All executable code, traces and fixtures are original.

- #235 draws on [CHRONOS and AION](https://arxiv.org/abs/2504.01477) by Hexu Li, Hengfeng Wei, Hongrong Ouyang, Yuxing Chen, Na Yang, Ruohao Zhang and Anqun Pan for time constraints, [Boomslang](https://arxiv.org/abs/2604.20587) by Jian Zhang, Shuai Mu and Cheng Tan ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) for alternative observations, and [Sharath Chandra Kampili](https://arxiv.org/abs/2612.04651) for retries. LeanRein checks bounded batches of version observations.
- #236 draws on [Davide Martinenghi](https://arxiv.org/abs/1312.2353) for pre/post-update integrity checks and [Michaël Marcozzi et al.](https://arxiv.org/abs/1501.05265) for testing SQL together with application paths.
- #237 applies the historical profile approach of [Reaper](https://arxiv.org/abs/2611.07739) by Yankai Rong, Zhaoyang Zhang, Shuang Liu, Wei Lu and Xiaoyong Du and adapts [Metamorphic Coverage](https://arxiv.org/abs/2508.16307) by Jinsheng Ba, Yuancheng Jiang and Manuel Rigger ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) to pairwise result separation in Lean and SQLite.
- #239 uses dependent request sequences inspired by [REST-ler](https://arxiv.org/abs/1806.09739) by Vaggelis Atlidakis, Patrice Godefroid and Marina Polishchuk.
- #240 adapts fault injection and retry ideas from [go-dst-kit](https://github.com/prince776/go-dst-kit), Ding et al. (Flux), [Perennial](https://github.com/mit-pdos/perennial), [GoJournal](https://github.com/mit-pdos/go-journal) and [Chipmunk](https://github.com/utsaslab/chipmunk). #241 uses the distinction between recovery and repeated execution from [Suneja et al.](https://arxiv.org/abs/2612.00477) and [Ma](https://arxiv.org/abs/2609.12216).
- #242 adapts first-failure attribution from [Lean4Agent](https://arxiv.org/abs/2606.06523). #244 draws on the harness integrity checks described by [Chen](https://arxiv.org/abs/2610.16067). The references were supplied in the issue descriptions. No third-party code was copied.
- The additional #239 cases draw on state identification by [van den Bos and Vaandrager](https://arxiv.org/abs/1907.11034) and database equivalence by [Wang et al.](https://arxiv.org/abs/1710.07660).
- #245 uses response validation and fault categories from the issue's [ACP](https://arxiv.org/abs/2612.16953) and [MCP fault taxonomy](https://arxiv.org/abs/2606.05339) references. The SQLite tests draw on transaction-aware reduction in Ferric and the distinction between isolation levels in [VerIso](https://arxiv.org/abs/2503.06284) and [Reduce Once, Verify Many](https://arxiv.org/abs/2608.07793). No external code was imported.
- #247 draws on [Li](https://arxiv.org/abs/2611.23307) for delayed attempts and [Zhang and Rigger](https://arxiv.org/abs/2501.11252) for constant-folding tests.
- #248 adapts proof checking from Tantow, Gerlach, Mennicke and Krötzsch, *Verifying Datalog Reasoning with Lean* (ITP 2025), and recursive SQL checks from [Shaikhha et al.](https://arxiv.org/abs/2612.37274) (CC BY 4.0).
- #249 draws on [Luo et al.](https://arxiv.org/abs/2612.25397) (CC BY 4.0) for tool consent drift. The issues supplied these design references. Code and tests are original.
- The #239 replay tests use ideas from [Nguyen et al.](https://arxiv.org/abs/2608.17546) and [Chu et al.](https://arxiv.org/abs/1802.02229) (CC BY-NC-SA 4.0) on dependencies and join equivalence, [Yang et al.](https://arxiv.org/abs/2604.08007) and [Miao et al.](https://arxiv.org/abs/1904.04467) on small distinguishing examples, and [SATORI](https://arxiv.org/abs/2508.16318) by Alonso et al. (CC BY 4.0) on response checks.
- The #247 migration tests use the equivalent database construction approach in Jiansen Song, Wensheng Dou et al., *Detecting Schema-Related Logic Bugs in Relational DBMSs via Equivalent Database Construction* (DDLCheck, PVLDB 2025). The issue supplied the reference. The fixtures, workloads and implementation are local to this project.
- #253 draws on [detest](https://github.com/k1LoW/detest) by k1LoW for deterministic scheduling, [Niu et al.](https://arxiv.org/abs/2612.41206) for distinguishing filter predicates, and [Wang et al.](https://arxiv.org/abs/2612.23632) for classifying SQL failures.
- #254 draws on [Sajjad Khan](https://arxiv.org/abs/2608.03836) for checkpoint contracts, [Ang, Pîrlea and Mathur](https://arxiv.org/abs/2610.15408) for ordering independent steps, [Sara Cohen](https://arxiv.org/abs/2609.09978) for distinguishing duplicate rows (all three CC BY 4.0), and [Cockroach Labs](https://github.com/cockroachdb/metamorphic) for comparing executions.
- #258 adapts authorization invariants from [HoldSpec](https://arxiv.org/abs/2610.14419) by Abhishek Sharma (CC BY 4.0) to LeanRein's conservative handling of expired dispatches. The conformance and migration checks draw on [Davis et al.](https://arxiv.org/abs/2608.18039) and [VeriMig](https://arxiv.org/abs/2612.04670). The issues supplied these references. All models and tests were written for this project.
- The #253 follow-ups use the examples supplied with references to [Chandra et al.](https://arxiv.org/abs/1411.6704) on distinguishing queries, [Zhang et al.](https://arxiv.org/abs/2006.04444) on realistic error injection and [Davis et al.](https://arxiv.org/abs/2006.00915) on model-based testing.
- #258 draws on [Bresolin et al.](https://arxiv.org/abs/1408.5967) for observing confirmation time and recovery separately.
- #260 uses argument validation inspired by [Yang, Bai and Lu](https://arxiv.org/abs/2603.10163) (CC BY 4.0), reads-from and final-writer checks from [Augur](https://arxiv.org/abs/2609.05288) by Geng et al. (CC BY 4.0), and comparisons of SQL representations from [ERIQ](https://arxiv.org/abs/2608.30385).
- #262 adapts the separation of task outcome, attempted actions and harm in [ExecSafe](https://arxiv.org/abs/2612.46545) by Zhiyu Shen et al. These design references were supplied in the issues. The implementations are original.
