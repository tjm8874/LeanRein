# LeanRein Native v2 build and runtime dependencies

The application, its HTTP handlers, the model client, the tool loop, the ledger and the executable policy are written in Lean. The binary contains compiled native code. There is no Go service, interpreter, shell command or SQLite CLI in the request path.

| Component | Source and boundary |
| --- | --- |
| Lean 4.36.0 | [Lean](https://github.com/leanprover/lean4/tree/v4.36.0) provides the compiler, runtime, `Std.Http.Server`, asynchronous TCP and standard libraries. The version is pinned in `lean-toolchain`. Trust the compiler, its bundled toolchain, the runtime, OS and system libraries. |
| Wire | `Wire/Basic.lean`, `Parser.lean` and `Printer.lean` adapt the JSON code from `src/lean/Lean/Data/Json` in that distribution. The source files retain their copyright notices. Changes isolate the runtime by replacing module imports and the namespace and opening `Std` in the printer. `bootstrap.py` checks those transformations, original and local SHA-256 values in `Wire/manifest.json` and `Wire/LICENSE`. |
| LeanSQLite | [leanprover/leansqlite](https://github.com/leanprover/leansqlite/tree/fed8102bf2d68d7eb1b1ec6c784cc1e0126584b7) at `fed8102bf2d68d7eb1b1ec6c784cc1e0126584b7` supplies the Lean wrapper, C FFI, SQLite 3.51.1 amalgamation and bundled extension code. The original dependency is built locally without a v1 search patch. `lean-native.json` pins its source tree. Database bindings, file locking and durability are trusted. |
| Factory v0.21.0 | [Lean Native](https://github.com/tjm8874/lean-verified-factory/tree/eb8b9a5c647d64561747160e05768898cb108017) checks the application build. `factory.lock.json` records the commit and verifier file hashes. Python and Go support verification only. |
| Model provider | A separately operated HTTP service on IPv4 loopback accepts `/v1/chat/completions`. Operators are responsible for routing, upstream credentials, model licensing and verifying billed costs. No models are distributed. |

LeanRein is MIT licensed. The distribution includes the project license, Apache 2.0 texts for Lean and LeanSQLite, and the Lean toolchain's third-party notices in `NOTICES.txt`. The runtime may dynamically link system libraries listed in `PROVENANCE.json`. The artifact size is reported for planning. There is no v2 size gate.

## Reading the evidence

- `lean-native-receipt.json` binds Lean sources, dependencies, checker hashes, theorem statements, axioms, static compiler IR paths, CLI probes and the binary digest. The checks cover the named policy definitions. The IR paths describe possible calls after proof erasure.
- `runtime-tests.json` records API and ledger checks on that binary. Separate provider-driver tests exercise framing and cancellation against deterministic local peers. One recovery case seeds a pre-dispatch SQLite state while the service is stopped.
- `v1-v2-comparison.json` records two Go source revisions and behavior on the same controlled inputs. A real forced termination exercises in-flight recovery. No inference speed or model quality conclusion follows.
- `PROVENANCE.json` and `SHA256SUMS.txt` bind the published files to the build. They are integrity records, without a detached signature. Verify the release source and commit before trusting them.

These checks do not prove the correctness of IO, the compiler, database behavior, the model's output or its reported usage. They do not certify every execution path. The service is single-tenant and intended for a dedicated, operator-controlled machine or VM.
