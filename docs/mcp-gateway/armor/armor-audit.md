# Quarterly 8-Area Codebase Armor Audit — `agentsea-mcp`

- **Schema:** `mcm/armor-audit/1` · **Mode:** `read-only` · **Generated:** `2026-12-18T01:38:53Z`
- **Target:** `/Users/macbook/Claude/Projects/AgentSea/products/agentsea-mcp` · **Git:** branch=`HEAD` sha=`HEAD`
- **Overall Armor Score:** **77/100 (Grade B)** (6/8 warranted areas scored; Not warranted: formal_verification; Not measured (excluded from average): historical_failures)
- **Deterministic Foundation (Layers 1-6 Avg):** **n/a** · **Software Factory Inversion Risk:** `LOW`

## 1. Baseline & What Already Works
- **Stack & scale:** no recognized code files — 0 source files, 0 test files (0 LOC); manifests: none.
- **Static analysis baseline:** 0 configured linters/typecheckers detected across 0 source files.
- **Testing baseline:** 0 test files found alongside 0 source file(s).
- **Feedback loops:** 0 CI workflow(s) (PR trigger=no, fake gates=0); no repo hooks (static 0-token scan; pass `--measure-checks` to time checks).
- **Agent instructions:** 0 project-owned file(s) (~0 est. tokens, 0 over budget).
- **Git history:** non-git directory or zero commits available for failure-pattern correlation.
- **Scope discipline & privacy:** formal verification = Not warranted (no critical state machines); read-only scan skipped 0 secret file(s) and no `.env.example` found.

## 2. 8-Area Deterministic Scorecard

| Area | Verdict | Score | Summary |
|---|---|---:|---|
| `codebase_shape` (1. Codebase Shape & Boundaries) | **Strong** | 90/100 | 0 source files, 0 test files, 0 LOC; 0 files > 1000L. |
| `static_analysis` (2. Static Analysis & Type Safety) | **Adequate** | 60/100 | 0 tool(s) configured, 0 stack gap(s), 0 type bypass(es). |
| `testing` (3. Testing & Verification Depth) | **Strong** | 90/100 | 0 test files (0 cases), 0 assertionless, 0 flaky signals. |
| `formal_verification` (4. Formal Verification & Invariants) | **Not warranted** | Not warranted | Not warranted: no high-risk financial/ledger, auth protocol, or concurrency state machines detected across 0 source files; TLA+/Lean/Z3 overhead outweighs ROI. |
| `runtime_correctness` (5. Runtime Correctness & Guardrails) | **Strong** | 92/100 | 0 silent swallows, 0 missing timeouts, 0 unsafe shell calls. |
| `feedback_loops` (6. Feedback Loops, CI & Hooks) | **Needs Work** | 52/100 | 0 CI workflow(s), 0 fake gate(s), 0 dispatch-only, hooks=no. |
| `agent_instructions` (7. Agent Instructions & Context Hygiene) | **Adequate** | 78/100 | 0 owned file(s) (~0 tokens), 0 bloated, 0 promotable prose, 0 duplicate markers, 0 stale refs. |
| `historical_failures` (8. Historical Failures & Regression Traps) | **Not measured** | Not measured | Not measured: no git history (0 commits inspected). |

## 3. Measured Read-Only Check Benchmarks
- Not executed in default 0-token static mode. Re-run with `--measure-checks` to benchmark safe read-only checks (timeout <= 60s).

## 4. Top Recommendations (0/12 max, ROI-ranked)
- No high-ROI armor gaps detected. Maintain hygiene with weekly `ai-sdlc garden --scan`.
## 5. Prioritized Roadmap

### 1. Quick wins (< 1h)
- None.

### 2. High-leverage (half-day to 1-2d)
- None.

### 3. Defer / Not warranted
- **[Not warranted] Formal verification (TLA+ / Lean / Z3)** (`formal_verification`): Not warranted: no high-risk financial/ledger, auth protocol, or concurrency state machines detected across 0 source files; TLA+/Lean/Z3 overhead outweighs ROI.
- **[Not warranted] Heavy mutation testing (Stryker / mutmut)** (`testing`): Not warranted: 0 source / 0 test files without high-risk financial/ledger/auth/concurrency state machines; fast deterministic unit and regression tests give far higher ROI.

## 6. Privacy & Read-Only Boundary Audit
- **Read-only target repo:** `True` · **Global `~/` credentials read:** `False` · **Secret files read:** `False`
- **Skipped secret/env files (never opened):** `0`
- **`.env.example` metadata files read (key names only):** `0`
- **Excluded vendor agent files (`.agentkit/adapters/` & `ak-*`):** `0`
