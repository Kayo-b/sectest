import type { HttpMethod, SurfaceOperation } from '../../surface/types.js';
import type { ProbeExchange } from '../../engine/types.js';

export type LlmRole = 'system' | 'user' | 'assistant' | 'tool';

export interface LlmToolCall {
  id: string;
  type: 'function';
  function: {
    name: string;
    arguments: string;
  };
}

export interface LlmMessage {
  role: LlmRole;
  content: string | null;
  tool_calls?: LlmToolCall[];
  tool_call_id?: string;
  name?: string;
}

export interface LlmToolDefinition {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface LlmChatRequest {
  messages: LlmMessage[];
  tools: LlmToolDefinition[];
  temperature?: number;
}

export interface LlmChatResponse {
  message: LlmMessage;
  finishReason?: string;
  usage?: {
    promptTokens?: number;
    completionTokens?: number;
    totalTokens?: number;
  };
}

export interface LlmClient {
  readonly model: string;
  readonly baseUrl: string;
  chat(request: LlmChatRequest): Promise<LlmChatResponse>;
}

export interface LedgerEntry {
  exchangeId: string;
  method: HttpMethod;
  concretePath: string;
  matchedPath: string;
  matchedOperation?: SurfaceOperation;
  persona?: string;
  exchange: ProbeExchange;
}

export interface ExploratoryTraceToolEvent {
  step: number;
  toolName: string;
  arguments: Record<string, unknown>;
  result: unknown;
}

export interface ExploratoryTraceRecord {
  timestamp: string;
  targetName: string;
  baseUrl: string;
  model: string;
  stepsUsed: number;
  requestsUsed: number;
  focus: string[];
  verifiedFindingRuleIds: string[];
  rejectedFindingsCount: number;
  messages: LlmMessage[];
  toolEvents: ExploratoryTraceToolEvent[];
}
