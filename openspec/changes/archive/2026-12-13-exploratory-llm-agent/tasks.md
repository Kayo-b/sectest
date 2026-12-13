# Tasks

## 1. Exploratory Contract Schema and LLM Client

- [x] 1.1 Extend `src/config/schema.ts`, `src/config/loader.ts`, `src/engine/types.ts`, and `src/cli/index.ts` with optional `exploratory` contract config (`baseUrl`, `model`, `apiKeyEnv`, `maxSteps`, `maxRequests`, `timeoutMs`, `temperature`, `traceOut`, `focus`), CLI `--trace-out <path>`, and injectable `LlmClient` seam; verify unit tests cover defaults (`http://localhost:11434/v1`, `qwen4:35b-a3b-nvfp4`) and schema validation.
- [x] 1.2 Implement OpenAI-compatible `/v1/chat/completions` client (`src/checks/exploratory/types.ts`, `src/checks/exploratory/llm-client.ts`) with optional `apiKeyEnv` Bearer header, strict TLS, timeout handling, and clean `EXPLORATORY_LLM_ERROR` diagnostics; verify unit tests cover tool-call parsing against a local mock OpenAI HTTP server and connection failure handling.

## 2. Sandboxed Tool Gateway and Exploratory Agent Check

- [x] 2.1 Implement sandboxed tool gateway (`src/checks/exploratory/tools.ts`) exposing `list_surface_operations`, `list_personas` (metadata only), `inspect_har_samples`, `probe_endpoint` (relative-path single-host lock, `maxRequests` cap, persona-blind `CredentialResolver` + `ProbeClient`, `ExchangeLedger`), and `report_finding` (rejecting unknown `exchangeId`); verify unit tests cover off-host rejection, budget exhaustion, persona-blind auth, and hallucinated `exchangeId` rejection.
- [x] 2.2 Implement `exploratory.agent` active check (`src/checks/exploratory/agent-check.ts`, `prodSafe: false`) with multi-turn tool loop, `maxSteps` cap, redacted JSONL trajectory export (`traceOut`), and wire `BUILT_IN_EXPLORATORY_CHECKS` into `src/engine/runner.ts` and `src/index.ts`; verify unit tests cover `--stage prod --layers exploratory` hard rejection (exit `2`), verified finding emission, and trace export.

## 3. Documentation and End-to-End Integration Verification

- [x] 3.1 Update `README.md` with local Ollama `qwen4:35b-a3b-nvfp4` exploratory run instructions, VPS/AWS hosted endpoint config, and `traces.jsonl` fine-tuning workflow; add `tests/e2e-exploratory.test.ts` running full CLI + HAR + mock OpenAI-compatible tool-calling server against our vulnerable mock API server (verifying chained discovery, rejected hallucination, verified finding in CLI/JSON/JUnit/SARIF, redacted `traces.jsonl`, and zero raw secrets); verify `npm run typecheck`, `npm run build`, `npm test`, and `openspec validate --all --strict` all pass.
