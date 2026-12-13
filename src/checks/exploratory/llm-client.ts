import { SectestError } from '../../engine/types.js';
import { REDACTED, redactText } from '../../http/redactor.js';
import type {
  LlmChatRequest,
  LlmChatResponse,
  LlmClient,
  LlmMessage,
  LlmToolCall,
} from './types.js';

export interface OpenAiLlmClientOptions {
  baseUrl: string;
  model: string;
  apiKeyEnv?: string;
  timeoutMs?: number;
  temperature?: number;
  env?: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
}

interface RawOpenAiToolCall {
  id?: unknown;
  type?: unknown;
  function?: {
    name?: unknown;
    arguments?: unknown;
  };
}

interface RawOpenAiResponse {
  choices?: Array<{
    finish_reason?: unknown;
    message?: {
      role?: unknown;
      content?: unknown;
      tool_calls?: unknown;
    };
  }>;
  usage?: {
    prompt_tokens?: unknown;
    completion_tokens?: unknown;
    total_tokens?: unknown;
  };
}

function scrubSecretValue(text: string, secret?: string): string {
  let out = redactText(text, 400);
  if (secret && secret.length > 0 && out.includes(secret)) {
    out = out.split(secret).join(REDACTED);
  }
  return out;
}

function isLocalOllamaUrl(baseUrl: string): boolean {
  try {
    const parsed = new URL(baseUrl);
    return (
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') &&
      parsed.port === '11434'
    );
  } catch {
    return false;
  }
}

function normalizeToolCalls(rawToolCalls: unknown): LlmToolCall[] | undefined {
  if (!Array.isArray(rawToolCalls) || rawToolCalls.length === 0) {
    return undefined;
  }
  const normalized: LlmToolCall[] = [];
  for (let i = 0; i < rawToolCalls.length; i += 1) {
    const entry = rawToolCalls[i] as RawOpenAiToolCall | undefined;
    if (!entry || typeof entry !== 'object') continue;
    const fnName = entry.function?.name;
    if (typeof fnName !== 'string' || fnName.trim().length === 0) continue;

    const rawArgs = entry.function?.arguments;
    const serializedArgs =
      typeof rawArgs === 'string'
        ? rawArgs
        : rawArgs !== undefined && rawArgs !== null
          ? JSON.stringify(rawArgs)
          : '{}';

    const id =
      typeof entry.id === 'string' && entry.id.trim().length > 0
        ? entry.id
        : `call_${i + 1}`;

    normalized.push({
      id,
      type: 'function',
      function: {
        name: fnName.trim(),
        arguments: serializedArgs,
      },
    });
  }
  return normalized.length > 0 ? normalized : undefined;
}

export function createOpenAiLlmClient(options: OpenAiLlmClientOptions): LlmClient {
  const normalizedBaseUrl = options.baseUrl.replace(/\/+$/, '');
  const endpoint = `${normalizedBaseUrl}/chat/completions`;
  const timeoutMs = options.timeoutMs ?? 60_000;
  const defaultTemp = options.temperature ?? 0.2;
  const env = options.env ?? process.env;
  const fetchFn = options.fetchImpl ?? fetch;

  return {
    model: options.model,
    baseUrl: normalizedBaseUrl,
    async chat(request: LlmChatRequest): Promise<LlmChatResponse> {
      let apiKey: string | undefined;
      if (options.apiKeyEnv) {
        apiKey = env[options.apiKeyEnv];
        if (!apiKey || apiKey.trim().length === 0) {
          throw new SectestError(
            `Missing required environment variable "${options.apiKeyEnv}" for exploratory.apiKeyEnv`,
            'EXPLORATORY_LLM_ERROR',
            2,
          );
        }
      }

      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      };
      if (apiKey) {
        headers.Authorization = `Bearer ${apiKey}`;
      }

      const body = JSON.stringify({
        model: options.model,
        messages: request.messages,
        tools: request.tools,
        tool_choice: 'auto',
        temperature: request.temperature ?? defaultTemp,
        stream: false,
      });

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      let response: Response;
      try {
        response = await fetchFn(endpoint, {
          method: 'POST',
          headers,
          body,
          signal: controller.signal,
        });
      } catch (err) {
        const rawErr =
          err instanceof Error
            ? err.name === 'AbortError'
              ? `timed out after ${timeoutMs}ms`
              : err.cause instanceof Error
                ? `${err.message} (${err.cause.message})`
                : err.message
            : String(err);
        const hint = isLocalOllamaUrl(normalizedBaseUrl)
          ? ` Ensure Ollama is running via "ollama serve" and model "${options.model}" is available.`
          : '';
        throw new SectestError(
          `Exploratory LLM request to "${endpoint}" failed: ${scrubSecretValue(rawErr, apiKey)}.${hint}`,
          'EXPLORATORY_LLM_ERROR',
          2,
        );
      } finally {
        clearTimeout(timer);
      }

      if (!response.ok) {
        let errText = '';
        try {
          errText = await response.text();
        } catch {
          errText = '';
        }
        const safeErr = errText ? `: ${scrubSecretValue(errText, apiKey)}` : '';
        throw new SectestError(
          `Exploratory LLM endpoint "${endpoint}" returned HTTP ${response.status} ${response.statusText}${safeErr}`,
          'EXPLORATORY_LLM_ERROR',
          2,
        );
      }

      let parsed: RawOpenAiResponse;
      try {
        parsed = (await response.json()) as RawOpenAiResponse;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new SectestError(
          `Exploratory LLM endpoint "${endpoint}" returned invalid JSON: ${scrubSecretValue(msg, apiKey)}`,
          'EXPLORATORY_LLM_ERROR',
          2,
        );
      }

      const firstChoice = Array.isArray(parsed.choices) ? parsed.choices[0] : undefined;
      const rawMsg = firstChoice?.message;
      if (!rawMsg || typeof rawMsg !== 'object') {
        throw new SectestError(
          `Exploratory LLM response from "${endpoint}" did not contain choices[0].message`,
          'EXPLORATORY_LLM_ERROR',
          2,
        );
      }

      const content =
        typeof rawMsg.content === 'string' ? rawMsg.content : null;
      const toolCalls = normalizeToolCalls(rawMsg.tool_calls);

      const message: LlmMessage = {
        role: 'assistant',
        content,
        ...(toolCalls ? { tool_calls: toolCalls } : {}),
      };

      const usage =
        parsed.usage && typeof parsed.usage === 'object'
          ? {
              promptTokens:
                typeof parsed.usage.prompt_tokens === 'number'
                  ? parsed.usage.prompt_tokens
                  : undefined,
              completionTokens:
                typeof parsed.usage.completion_tokens === 'number'
                  ? parsed.usage.completion_tokens
                  : undefined,
              totalTokens:
                typeof parsed.usage.total_tokens === 'number'
                  ? parsed.usage.total_tokens
                  : undefined,
            }
          : undefined;

      return {
        message,
        finishReason:
          typeof firstChoice?.finish_reason === 'string'
            ? firstChoice.finish_reason
            : undefined,
        usage,
      };
    },
  };
}
