# Design

## Context

See [proposal.md](./proposal.md) and [exploratory-llm-agent/spec.md](./specs/exploratory-llm-agent/spec.md).

Local Ollama runs `qwen4:35b-a3b-nvfp4` at `http://localhost:11434/v1/chat/completions` with OpenAI-compatible tool calling. Using the exact same OpenAI `/v1/chat/completions` protocol means moving to a hosted vLLM/SGLang server on a VPS or AWS GPU instance requires only changing `exploratory.baseUrl` and `exploratory.apiKeyEnv`.

## Goals / Non-Goals

**Goals:**
- Enforce every safety invariant in code (single-host relative paths, `maxSteps`, `maxRequests`, `prodSafe: false`, persona-blind credential injection, exchange-ledger citation check) so safety NEVER depends on prompt obedience.
- Feed both `TargetSurface` (OpenAPI) and `HarTrafficSummary` (real QA traffic when `--har` is passed) to the model via compact, token-efficient tools so local 35B MoE context stays crisp and fast.
- Export clean, redacted JSONL traces (`traces.jsonl`) ready for benchmarking base Qwen4 and curating future LoRA fine-tuning datasets.

**Non-Goals:**
- Supporting non-OpenAI proprietary wire protocols (Ollama, vLLM, SGLang, LM Studio, LiteLLM, and OpenAI all speak `/v1/chat/completions`).
- Streaming tokens to terminal UI (structured non-streaming JSON tool calls are deterministic and simpler for CI).

## Decisions

### 1. Module Boundaries (`src/checks/exploratory/`)

```text
src/checks/exploratory/
  types.ts         # LlmClient, OpenAI chat message/tool types, ExploratoryTraceRecord
  llm-client.ts    # OpenAI-compatible /v1/chat/completions client (Ollama / vLLM / AWS)
  tools.ts         # Sandboxed tool definitions + ExchangeLedger + anti-hallucination verifier
  agent-check.ts   # exploratoryAgentCheck (ActiveCheck, layer: 'exploratory', prodSafe: false)
  index.ts         # BUILT_IN_EXPLORATORY_CHECKS + exports
```

### 2. Exchange Ledger & Zero-Hallucination Guarantee

- Every `probe_endpoint` call increments `ex-1`, `ex-2`, ... and stores `{ exchangeId, method, concretePath, matchedOperation, persona, exchange }` (already redacted by `ProbeClient`).
- `report_finding` validates `exchangeId` against the ledger AND enforces a valid `ruleSuffix` (`^[a-z0-9-]+$`), maps `path` via `matchZapUrlToSurface` to the OpenAPI template when possible, and attaches the ledger's redacted `exchange.request`/`exchange.response` directly as `FindingEvidence` (never trusting unverified text copied by the model!).

### 3. Opt-In Activation & Graceful LLM Unavailability

- `exploratoryAgentCheck` (`prodSafe: false`) runs ONLY in `test` stage AND ONLY when `contract.exploratory` is defined OR `--layers exploratory` is explicitly requested.
- If the local Ollama server (or remote vLLM endpoint) is down/unreachable, `llm-client.ts` throws `SectestError(..., 'EXPLORATORY_LLM_ERROR', 2)` with an actionable hint (`Ensure Ollama is running via "ollama serve"` when pointing at `localhost:11434`).
