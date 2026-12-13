# exploratory-llm-agent Specification

## Purpose
Runs a strictly sandboxed, test-stage-only OpenAI-compatible LLM exploratory security loop (local Ollama Qwen4 or hosted VPS/AWS endpoint) with single-host isolation, persona-blind auth, hard budgets, exchange-verified findings, and redacted trace export.

## Requirements

### Requirement: Test-stage-only exploratory configuration and stage guardrails
The system SHALL support an optional `exploratory` section in `sectest.yaml` (`baseUrl` defaulting to `http://localhost:11434/v1`, `model` defaulting to `qwen4:35b-a3b-nvfp4`, `apiKeyEnv`, `maxSteps`, `maxRequests`, `timeoutMs`, `temperature`, `traceOut`, `focus`) and SHALL refuse to run the `exploratory` layer in `prod` stage with exit code `2` and zero LLM or HTTP requests.

#### Scenario: Exploratory layer requested on prod fails fast
- **GIVEN** a valid `sectest.yaml` with an `exploratory` section
- **WHEN** `sectest run -c sectest.yaml --stage prod --layers exploratory` executes
- **THEN** the system exits with code `2` (`STAGE_CHECK_NOT_ALLOWED`) without calling the LLM endpoint or target API

### Requirement: Sandboxed single-host, persona-blind, budget-bounded tool gateway
The system SHALL expose only sandboxed inspection and probe tools to the LLM, rejecting any `probe_endpoint` path that is not a relative `/`-prefixed path (preventing off-host SSRF), injecting credentials strictly by persona name via `CredentialResolver` (never returning raw tokens, cookies, or env var names to the LLM), and halting probes when `maxRequests` or `maxSteps` is reached.

#### Scenario: Off-host URL in probe_endpoint is rejected by sandbox
- **GIVEN** an active exploratory run targeting `https://staging.example.com`
- **WHEN** the LLM calls `probe_endpoint` with `path: "http://169.254.169.254/latest/meta-data/"` or `"//evil.example/steal"`
- **THEN** the tool gateway refuses the request without issuing any network call and returns an error message to the model

#### Scenario: LLM probes as a persona without ever seeing raw credentials
- **GIVEN** persona `tenantB_admin` backed by `TOK_B`
- **WHEN** the LLM calls `list_personas` and `probe_endpoint({ method: "GET", path: "/v1/accounts/t1/users", persona: "tenantB_admin" })`
- **THEN** `CredentialResolver` injects the token into `ProbeClient`, and neither the tool output nor the trace ever contains the raw token or env var name

#### Scenario: Hard maxRequests budget prevents runaway probing
- **GIVEN** `exploratory.maxRequests: 2`
- **WHEN** the LLM attempts a 3rd `probe_endpoint` call
- **THEN** the gateway blocks the 3rd HTTP request and informs the model that the request budget is exhausted

### Requirement: Exchange-ledger anti-hallucination finding verification
Every `report_finding` tool call from the LLM MUST cite a valid `exchangeId` recorded by `probe_endpoint` during the current run; citations to missing or invented `exchangeId` values SHALL be rejected without emitting a finding, and accepted findings SHALL attach the verified redacted evidence from that ledger entry.

#### Scenario: Hallucinated finding without recorded exchangeId is rejected
- **GIVEN** an exploratory run where only `ex-1` was executed
- **WHEN** the LLM calls `report_finding` citing `exchangeId: "ex-999"`
- **THEN** the tool rejects the finding and zero findings are added to the report

#### Scenario: Verified finding referencing recorded exchangeId is emitted
- **GIVEN** `ex-1` recorded a `200 OK` cross-tenant response to `tenantB_admin`
- **WHEN** the LLM calls `report_finding` citing `exchangeId: "ex-1"`
- **THEN** the system emits an `exploratory.<ruleSuffix>` finding carrying the redacted request/response evidence from `ex-1`

### Requirement: OpenAI-compatible client and redacted trajectory export
The system SHALL communicate with any OpenAI-compatible `/v1/chat/completions` endpoint (using optional `Authorization: Bearer ${env[apiKeyEnv]}` when configured, with strict TLS) and, when `traceOut` (or `--trace-out`) is set, SHALL append a redacted JSONL trajectory record containing the conversation tool trace and verified findings with zero raw credentials.

#### Scenario: Redacted JSONL trajectory written for evaluation and fine-tuning
- **GIVEN** `exploratory.traceOut` pointing to a file path and an exploratory run that executes probes and reports a verified finding
- **WHEN** the run finishes
- **THEN** a valid JSON line is appended containing model, target, step/request counts, redacted tool trace, and verified finding IDs, with zero raw tokens or API keys
