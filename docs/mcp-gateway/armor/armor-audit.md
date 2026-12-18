# Quarterly 8-Area Codebase Armor Audit — `agentsea-mcp`

- **Schema:** `mcm/armor-audit/1` · **Mode:** `read-only` · **Generated:** `2026-12-18T02:26:32Z`
- **Target:** `/Users/macbook/Claude/Projects/AgentSea/products/agentsea-mcp` · **Git:** branch=`main` sha=`da46daa9ac61`
- **Overall Armor Score:** **55/100 (Grade C)** (8/8 warranted areas scored; Not warranted: none; Not measured (excluded from average): none)
- **Deterministic Foundation (Layers 1-6 Avg):** **42/100** · **Software Factory Inversion Risk:** `HIGH (strengthen Layers 1-6 before adding more prompts/agents)`

## 1. Baseline & What Already Works
- **Stack & scale:** typescript: 111, python: 1, javascript: 1 — 77 source files, 36 test files (43144 LOC); manifests: package.json, Dockerfile.
- **Static analysis configured:** tsc.
- **Testing baseline:** 36 test file(s) (208 cases, test/source ratio 0.468) via unittest, vitest.
- **Feedback loops:** 0 CI workflow(s) (PR trigger=no, fake gates=0); no repo hooks (static 0-token scan; pass `--measure-checks` to time checks).
- **Agent instructions:** 4 project-owned file(s) (~1148 est. tokens, 0 over budget).
- **Git history (24 commits on `main`):** fix ratio 0% (0 fixes), 0 revert(s).
- **Scope discipline & privacy:** formal verification = Warranted (financial_ledger); read-only scan skipped 0 secret file(s) and read metadata from .env.example.

## 2. 8-Area Deterministic Scorecard

| Area | Verdict | Score | Summary |
|---|---|---:|---|
| `codebase_shape` (1. Codebase Shape & Boundaries) | **Needs Work** | 35/100 | 77 source files, 36 test files, 43144 LOC; 5 files > 1000L. |
| `static_analysis` (2. Static Analysis & Type Safety) | **Needs Work** | 50/100 | 1 tool(s) configured, 3 stack gap(s), 0 type bypass(es). |
| `testing` (3. Testing & Verification Depth) | **Needs Work** | 40/100 | 36 test files (208 cases), 7 assertionless, 29 flaky signals. |
| `formal_verification` (4. Formal Verification & Invariants) | **Critical Gap** | 30/100 | Warranted due to financial_ledger; 0 executable formal spec(s), 0 total formal artifact(s), 0 property-test tool(s). |
| `runtime_correctness` (5. Runtime Correctness & Guardrails) | **Needs Work** | 57/100 | 11 silent swallows, 0 missing timeouts, 0 unsafe shell calls. |
| `feedback_loops` (6. Feedback Loops, CI & Hooks) | **Needs Work** | 42/100 | 0 CI workflow(s), 0 fake gate(s), 0 dispatch-only, hooks=no. |
| `agent_instructions` (7. Agent Instructions & Context Hygiene) | **Strong** | 92/100 | 4 owned file(s) (~1148 tokens), 0 bloated, 0 promotable prose, 0 duplicate markers, 0 stale refs. |
| `historical_failures` (8. Historical Failures & Regression Traps) | **Strong** | 92/100 | 24 commits inspected: fix_ratio=0%, reverts=0, bug_patterns=0. |

## 3. Measured Read-Only Check Benchmarks
- Not executed in default 0-token static mode. Re-run with `--measure-checks` to benchmark safe read-only checks (timeout <= 60s).

## 4. Top Recommendations (9/12 max, ROI-ranked)
### 1. [P0] Eliminate silent exception swallowing (`except: pass` / `catch {}`) and enforce via lint (`runtime_correctness` · effort `< 1h`)
- **Evidence:** `packages/core/src/artifacts/gateway.ts:535 (catch {}); packages/core/src/events/webhook.ts:301 (catch {}); packages/core/src/governance/sod.ts:88 (catch {})`
- **Problem prevented:** Production failures and agent bugs vanishing silently without logs or error propagation
- **Concrete tool:** Ruff `E722`/`S110` (Python) and ESLint `no-empty` (JS/TS) in CI
- **Verify command:** `ruff check --select E722,S110 .`

### 2. [P0] Add fail-closed PR CI workflow running lint, typecheck, and tests (`feedback_loops` · effort `half-day`)
- **Evidence:** `0 workflow files found for 77 source files`
- **Problem prevented:** Unverified PRs merging broken code without automated checks
- **Concrete tool:** GitHub Actions `.github/workflows/ci.yml` triggered on `pull_request` and `push`
- **Verify command:** `ai-sdlc ci --audit --target .`

### 3. [P1] Configure Python static analysis (`ruff` + `mypy`/`pyright`) in `pyproject.toml` and CI (`static_analysis` · effort `< 1h`)
- **Evidence:** `1 Python file(s) missing: ruff (Python linter), mypy or pyright (Python type checker)`
- **Problem prevented:** Unused imports, silent errors, and type mismatches reaching runtime
- **Concrete tool:** `ruff check .` + `mypy .` (or `pyright`) configured in `pyproject.toml`
- **Verify command:** `ruff check . && mypy .`

### 4. [P1] Configure `biome` or `eslint` for TypeScript/JavaScript static checks (`static_analysis` · effort `< 1h`)
- **Evidence:** `112 JS/TS file(s) with neither eslint nor biome configured`
- **Problem prevented:** Code smells, unsafe `any`, and empty catches propagating across JS/TS modules
- **Concrete tool:** `biome.json` (`biome check .`) or flat `eslint.config.mjs` in CI
- **Verify command:** `npx biome check .`

### 5. [P1] Add stateful property/invariant checks for high-risk domain state machines (`formal_verification` · effort `1-2d`)
- **Evidence:** `packages/core/src/rest/handlers.ts:702 (const idempotencyKey = c.req.header("idempotency-key") ?? undefined;); packages/core/src/rest/handlers.ts:703 (const outcome = await port.ru`
- **Problem prevented:** Invalid state transitions, balance drift, or race/authorization bugs in critical flows
- **Concrete tool:** Stateful property tests (`hypothesis` `RuleBasedStateMachine` / `fast-check`) or focused TLA+/Z3 model
- **Verify command:** `python3 -m unittest discover -s tests -v`

### 6. [P1] Add real behavioral assertions to assertionless and mock-only tests (`testing` · effort `half-day`)
- **Evidence:** `docs/mcp-gateway/tests/test_acceptance_mcp_gateway.py:7 (def test_us_001_1()); docs/mcp-gateway/tests/test_acceptance_mcp_gateway.py:14 (def test_us_001_2()); docs/mcp-gateway/test`
- **Problem prevented:** False-green test suites that pass even when production logic is broken
- **Concrete tool:** Assert concrete return values, state transitions, and error paths instead of call counts only
- **Verify command:** `python3 -m unittest discover -s tests -v`

### 7. [P1] Replace unmocked sleeps, wall-clock calls, randomness, and live network calls in tests (`testing` · effort `half-day`)
- **Evidence:** `packages/core/test/w02-schema.test.ts:82 (const start = Date.now();); packages/core/test/w02-schema.test.ts:86 (expect(Date.now() - start).toBeLessThan(200);); test/conformance/con`
- **Problem prevented:** Non-deterministic CI flakes causing retries and hiding genuine regressions
- **Concrete tool:** Injected clocks, fixed RNG seeds, and offline mock/fixture transport
- **Verify command:** `python3 -m unittest discover -s tests -v`

### 8. [P2] Add lightweight pre-commit / git hook running fast lint and secret checks (`feedback_loops` · effort `< 1h`)
- **Evidence:** `0 hooks configured across 77 source files`
- **Problem prevented:** Avoidable lint, formatting, and secret issues waiting for slow CI round-trips
- **Concrete tool:** `.pre-commit-config.yaml` or `.githooks/pre-commit` running fast checks (< 5s)
- **Verify command:** `pre-commit run --all-files`

### 9. [P2] Decompose oversized god files (> 600 / 1000 lines) into cohesive modules (`codebase_shape` · effort `1-2d`)
- **Evidence:** `packages/core/src/compose.ts:1176 (1176 lines (> 1000)); packages/core/src/federation/catalog.ts:1387 (1387 lines (> 1000)); packages/core/src/protocol/http.ts:1145 (1145 lines (> `
- **Problem prevented:** High merge conflicts, large agent context reads, and brittle cross-cutting edits
- **Concrete tool:** Extract cohesive sub-modules with thin public facade and existing regression tests
- **Verify command:** `ai-sdlc armor-audit --target . --json`

## 5. Prioritized Roadmap

### 1. Quick wins (< 1h)
- **[P0] Eliminate silent exception swallowing (`except: pass` / `catch {}`) and enforce via lint** (`runtime_correctness`) — verify: `ruff check --select E722,S110 .`
- **[P1] Configure Python static analysis (`ruff` + `mypy`/`pyright`) in `pyproject.toml` and CI** (`static_analysis`) — verify: `ruff check . && mypy .`
- **[P1] Configure `biome` or `eslint` for TypeScript/JavaScript static checks** (`static_analysis`) — verify: `npx biome check .`
- **[P2] Add lightweight pre-commit / git hook running fast lint and secret checks** (`feedback_loops`) — verify: `pre-commit run --all-files`

### 2. High-leverage (half-day to 1-2d)
- **[P0] Add fail-closed PR CI workflow running lint, typecheck, and tests** (`feedback_loops`, effort `half-day`) — verify: `ai-sdlc ci --audit --target .`
- **[P1] Add stateful property/invariant checks for high-risk domain state machines** (`formal_verification`, effort `1-2d`) — verify: `python3 -m unittest discover -s tests -v`
- **[P1] Add real behavioral assertions to assertionless and mock-only tests** (`testing`, effort `half-day`) — verify: `python3 -m unittest discover -s tests -v`
- **[P1] Replace unmocked sleeps, wall-clock calls, randomness, and live network calls in tests** (`testing`, effort `half-day`) — verify: `python3 -m unittest discover -s tests -v`
- **[P2] Decompose oversized god files (> 600 / 1000 lines) into cohesive modules** (`codebase_shape`, effort `1-2d`) — verify: `ai-sdlc armor-audit --target . --json`

### 3. Defer / Not warranted
- None.

## 6. Privacy & Read-Only Boundary Audit
- **Read-only target repo:** `True` · **Global `~/` credentials read:** `False` · **Secret files read:** `False`
- **Skipped secret/env files (never opened):** `0`
- **`.env.example` metadata files read (key names only):** `1`
- **Excluded vendor agent files (`.agentkit/adapters/` & `ak-*`):** `0`
