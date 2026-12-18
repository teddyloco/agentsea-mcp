# AGENTS.md — agentsea-mcp

Agent = Model + Harness. These rules are the harness; they override model preference.

## Invariants (MUST NOT)
- MUST NOT commit, print or log secrets (API keys, tokens, credentials, `.env`).
- MUST NOT read or write outside the project root or inside `.git/`.
- MUST NOT add files, abstractions or dependencies the spec does not require (YAGNI).
- MUST NOT weaken, skip or delete tests to make them pass.
- MUST NOT loop forever: stop after 5 iterations and after 3 heal cycles; report the blocker.
- MUST NOT push, deploy or touch production without explicit owner approval.
- MUST NOT widen scope beyond the Acceptance Criteria in `spec.md`.

## Workflow
1. Read `spec.md` (Acceptance Criteria, Non-Goals) and `plan.md`.
2. Implement the smallest diff that satisfies one task.
3. Run `<set test_cmd in .ai-sdlc/config.json>`; fix only what fails; max 3 cycles.
4. Audit the diff before handoff: `python3 -m pipeline_engine.cli audit --target .`

## Commands
- Lint: `<none configured>`
- Typecheck: `<none configured>`
- Test: `<set test_cmd in .ai-sdlc/config.json>`

## Project notes
(none)
