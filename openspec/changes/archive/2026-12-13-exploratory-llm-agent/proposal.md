# Proposal

## Why

Deterministic checks (Layers 1–3 and HAR replay) excel at fast, repeatable PR and post-deploy CI gates, but cannot easily anticipate multi-step business-logic flaws, chained cross-tenant workflows, or unexpected mass-assignment fields. Integrating a sandboxed, tool-calling exploratory agent (`exploratory` layer, `test` stage only) backed by an OpenAI-compatible LLM endpoint—running locally against Ollama (`qwen4:35b-a3b-nvfp4`) today and portable to a hosted VPS/AWS vLLM server later—lets QA teams run exploratory security passes while keeping hard safety bounds, persona-blind credential isolation, evidence-verified findings, and redacted trace logging for future evaluation or fine-tuning.

## What Changes

- Extend `sectest.yaml` (backward-compatibly) with an optional `exploratory` configuration section (`baseUrl`, `model`, `apiKeyEnv`, `maxSteps`, `maxRequests`, `timeoutMs`, `temperature`, `traceOut`, `focus`) plus CLI `--trace-out <path>` override.
- Implement an OpenAI-compatible `/v1/chat/completions` tool-calling client (`src/checks/exploratory/llm-client.ts`) defaulting to local Ollama (`http://localhost:11434/v1` and `qwen4:35b-a3b-nvfp4`) with optional env-backed `apiKeyEnv` for remote VPS/AWS endpoints and an injectable `LlmClient` seam for deterministic testing.
- Implement a strictly sandboxed tool gateway (`src/checks/exploratory/tools.ts`) exposing only five read/probe tools (`list_surface_operations`, `list_personas`, `inspect_har_samples`, `probe_endpoint`, `report_finding`) with:
  - Single-host lock rejecting absolute or protocol-relative URLs so the model can never pivot off `target.baseUrl`.
  - Persona-blind auth via `CredentialResolver` + `ProbeClient` (the model passes persona names only and never sees raw tokens, cookies, or API keys).
  - Hard `maxSteps` and `maxRequests` budgets.
  - Anti-hallucination evidence verification: `report_finding` MUST cite a real `exchangeId` recorded in `ProbeClient`'s exchange ledger or it is rejected.
- Implement the `exploratory.agent` active check (`layer: 'exploratory'`, `prodSafe: false` — hard-blocked in `--stage prod` with exit code `2` and zero LLM or HTTP calls) with redacted JSONL trajectory export (`traceOut`) for benchmarking and future LoRA fine-tuning.
- Add unit and E2E tests using a local mock OpenAI-compatible tool-calling server + our vulnerable/hardened mock API server.

### Out of Scope

- Running LoRA fine-tuning jobs inside `sectest` (this change produces clean redacted `traces.jsonl` datasets that external MLX/LoRA pipelines can consume).
- Granting shell access, filesystem access, or multi-host network access to the LLM.
- Running the exploratory agent on `prod` or on every fast PR gate (explicitly opt-in in `test` stage).

## Capabilities

### New Capabilities

- `exploratory-llm-agent`: Runs a strictly sandboxed, test-stage-only OpenAI-compatible tool-calling security exploration loop (local Ollama Qwen4 or remote VPS/AWS endpoint) over OpenAPI, personas, and optional HAR context, enforcing single-host isolation, persona-blind auth, hard step/request budgets, exchange-ledger finding verification, and redacted JSONL trace export.

### Modified Capabilities

<!-- None: plugs into existing ActiveCheck, CredentialResolver, ProbeClient, HarTrafficSummary, and CI reporter seams without altering archived specs. -->

## Impact

- **Affected modules:**
  - `src/config/schema.ts`, `src/config/loader.ts`, `src/cli/index.ts` (optional `exploratory` contract config + `--trace-out` flag).
  - `src/checks/exploratory/` (new module: `types.ts`, `llm-client.ts`, `tools.ts`, `agent-check.ts`, `index.ts`).
  - `src/engine/types.ts`, `src/engine/runner.ts`, `src/index.ts` (wire `BUILT_IN_EXPLORATORY_CHECKS`, `exploratory` config, and injectable `llmClient`).
  - `tests/` (unit tests for tool gateway guardrails, anti-hallucination verification, budget enforcement, prod-stage blocking, OpenAI client, and E2E multi-step exploratory run + trace export).
  - `README.md` (local Ollama `qwen4:35b-a3b-nvfp4` setup, VPS/AWS migration via `baseUrl`/`apiKeyEnv`, and `traces.jsonl` fine-tuning workflow).
- **Dependencies:** Zero new npm dependencies.
