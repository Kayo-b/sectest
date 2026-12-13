import fs from 'node:fs/promises';
import path from 'node:path';
import { ExploratoryConfigSchema } from '../../config/schema.js';
import type {
  ActiveCheck,
  CheckExecutionContext,
  RawFinding,
} from '../../engine/types.js';
import { createOpenAiLlmClient } from './llm-client.js';
import {
  createExploratoryToolGateway,
  EXPLORATORY_TOOL_DEFINITIONS,
} from './tools.js';
import type {
  ExploratoryTraceRecord,
  ExploratoryTraceToolEvent,
  LlmMessage,
} from './types.js';

function buildSystemPrompt(focus: string[], maxSteps: number, maxRequests: number): string {
  return [
    'You are a sandboxed CI API security verification agent operating inside a test-stage QA harness.',
    `Focus areas: ${focus.join(', ')}.`,
    `Hard budgets: maxSteps=${maxSteps}, maxRequests=${maxRequests}.`,
    '',
    'Rules:',
    '1. First inspect the discovered API operations (list_surface_operations), available personas (list_personas), and any captured QA HAR traffic (inspect_har_samples).',
    '2. Form concrete authorization or business-logic verification hypotheses (e.g. cross-tenant BOLA/IDOR, privilege escalation / BFLA, unauthenticated access to captured/shadow routes, mass assignment, or unexpected state mutation).',
    '3. Test hypotheses using probe_endpoint with relative paths starting with "/" and persona names from list_personas. Credentials are injected automatically by the sandbox.',
    '4. Call report_finding ONLY for vulnerabilities verified by a real probe_endpoint response, citing its exact exchangeId (e.g. "ex-1"). Never invent or guess an exchangeId.',
    '5. When finished or when the request budget is exhausted, reply with a concise plain-text summary and no tool calls.',
  ].join('\n');
}

function buildInitialUserPrompt(ctx: CheckExecutionContext, focus: string[]): string {
  const personaNames = Object.keys(ctx.personasMeta ?? {});
  const harInfo = ctx.harTraffic
    ? `HAR traffic loaded: ${ctx.harTraffic.inScopeEntries} in-scope entries (${ctx.harTraffic.shadowEndpoints.length} shadow endpoints).`
    : 'No HAR traffic file was supplied.';

  return [
    `Target API: "${ctx.surface.targetName}" (${ctx.surface.operations.length} OpenAPI operations discovered).`,
    `Configured personas (${personaNames.length}): ${personaNames.length > 0 ? personaNames.join(', ') : 'none'}.`,
    harInfo,
    `Requested focus areas: ${focus.join(', ')}.`,
    'Begin your inspection and report only exchange-verified security findings.',
  ].join('\n');
}

function parseToolArguments(raw: string): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, value: {} };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ok: true, value: parsed as Record<string, unknown> };
    }
    return { ok: false, error: 'Tool arguments must decode to a JSON object' };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, error: `Invalid JSON in tool arguments: ${msg}` };
  }
}

export const exploratoryAgentCheck: ActiveCheck = {
  id: 'exploratory.agent',
  layer: 'exploratory',
  prodSafe: false,
  description:
    'Sandboxed OpenAI-compatible LLM exploratory security verification loop (test-stage only)',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    if (ctx.stage !== 'test') {
      return [];
    }

    const explicitlyRequested = ctx.explicitLayers?.includes('exploratory') ?? false;
    if (!ctx.exploratory && !explicitlyRequested) {
      return [];
    }

    const cfg = ExploratoryConfigSchema.parse(ctx.exploratory ?? {});
    const env = ctx.env ?? process.env;
    const knownSecretValues: string[] = [];
    if (cfg.apiKeyEnv) {
      const apiKey = env[cfg.apiKeyEnv];
      if (apiKey) {
        knownSecretValues.push(apiKey);
      }
    }

    const llmClient =
      ctx.llmClient ??
      createOpenAiLlmClient({
        baseUrl: cfg.baseUrl,
        model: cfg.model,
        apiKeyEnv: cfg.apiKeyEnv,
        timeoutMs: cfg.timeoutMs,
        temperature: cfg.temperature,
        env,
      });

    const gateway = createExploratoryToolGateway({
      ctx,
      maxRequests: cfg.maxRequests,
      knownSecretValues,
    });

    const messages: LlmMessage[] = [
      {
        role: 'system',
        content: buildSystemPrompt(cfg.focus, cfg.maxSteps, cfg.maxRequests),
      },
      {
        role: 'user',
        content: buildInitialUserPrompt(ctx, cfg.focus),
      },
    ];
    const toolEvents: ExploratoryTraceToolEvent[] = [];
    let stepsUsed = 0;

    for (let step = 1; step <= cfg.maxSteps; step += 1) {
      const response = await llmClient.chat({
        messages,
        tools: EXPLORATORY_TOOL_DEFINITIONS,
        temperature: cfg.temperature,
      });
      stepsUsed = step;

      const assistantMsg: LlmMessage = {
        role: 'assistant',
        content:
          response.message.content !== null
            ? gateway.scrubString(response.message.content)
            : null,
        ...(response.message.tool_calls
          ? { tool_calls: response.message.tool_calls }
          : {}),
      };
      messages.push(assistantMsg);

      const toolCalls = response.message.tool_calls;
      if (!toolCalls || toolCalls.length === 0) {
        break;
      }

      for (const toolCall of toolCalls) {
        const parsedArgs = parseToolArguments(toolCall.function.arguments);
        let result: unknown;
        let recordedArgs: Record<string, unknown>;

        if (!parsedArgs.ok) {
          recordedArgs = { raw: toolCall.function.arguments };
          result = { error: parsedArgs.error };
        } else {
          recordedArgs = parsedArgs.value;
          result = await gateway.executeTool(toolCall.function.name, parsedArgs.value);
        }

        const safeArgs = gateway.scrubUnknown(recordedArgs);
        const safeResult = gateway.scrubUnknown(result);
        toolEvents.push({
          step,
          toolName: toolCall.function.name,
          arguments: safeArgs,
          result: safeResult,
        });

        messages.push({
          role: 'tool',
          tool_call_id: toolCall.id,
          name: toolCall.function.name,
          content: JSON.stringify(safeResult),
        });
      }
    }

    const findings = gateway.getFindings();

    if (ctx.exploratoryTraceOut) {
      const traceRecord: ExploratoryTraceRecord = gateway.scrubUnknown({
        timestamp: new Date().toISOString(),
        targetName: ctx.surface.targetName,
        baseUrl: ctx.surface.baseUrl,
        model: llmClient.model,
        stepsUsed,
        requestsUsed: gateway.getRequestsUsed(),
        focus: cfg.focus,
        verifiedFindingRuleIds: findings.map((f) => f.ruleId),
        rejectedFindingsCount: gateway.getRejectedFindingsCount(),
        messages,
        toolEvents,
      });

      const resolvedOut = path.resolve(ctx.exploratoryTraceOut);
      await fs.mkdir(path.dirname(resolvedOut), { recursive: true });
      await fs.appendFile(resolvedOut, `${JSON.stringify(traceRecord)}\n`, 'utf8');
    }

    return findings;
  },
};
