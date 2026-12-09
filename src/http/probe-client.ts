import { READ_ONLY_METHODS } from '../surface/types.js';
import {
  SectestError,
  type PassiveInspector,
  type ProbeClientInterface,
  type ProbeExchange,
  type ProbeRequest,
  type RawFinding,
  type Stage,
} from '../engine/types.js';
import { redactHeaders, redactText, redactUrl } from './redactor.js';

const MAX_INSPECT_BODY_BYTES = 256 * 1024;

const TLS_ERROR_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
]);

class Semaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];

  constructor(private readonly max: number) {}

  async acquire(): Promise<void> {
    if (this.active < this.max) {
      this.active += 1;
      return;
    }
    await new Promise<void>((resolve) => {
      this.queue.push(resolve);
    });
    this.active += 1;
  }

  release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.queue.shift();
    if (next) {
      next();
    }
  }
}

export interface ProbeClientOptions {
  baseUrl: string;
  stage: Stage;
  timeoutMs?: number;
  concurrency?: number;
  delayMs?: number;
  toolVersion?: string;
  passiveInspectors?: PassiveInspector[];
  onPassiveFindings?: (findings: RawFinding[]) => void;
}

function extractErrorCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const record = err as { code?: unknown; cause?: unknown };
  if (typeof record.code === 'string') return record.code;
  if (record.cause) return extractErrorCode(record.cause);
  return undefined;
}

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    const causeMsg =
      err.cause instanceof Error ? ` (${err.cause.message})` : '';
    return `${err.message}${causeMsg}`;
  }
  return String(err);
}

export class ProbeClient implements ProbeClientInterface {
  readonly stage: Stage;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly delayMs: number;
  private readonly userAgent: string;
  private readonly semaphore: Semaphore;
  private readonly passiveInspectors: PassiveInspector[];
  private readonly onPassiveFindings?: (findings: RawFinding[]) => void;

  constructor(options: ProbeClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.stage = options.stage;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.delayMs = options.delayMs ?? 0;
    this.userAgent = `sectest/${options.toolVersion ?? '0.1.0'}`;
    this.semaphore = new Semaphore(Math.max(1, options.concurrency ?? 5));
    this.passiveInspectors = options.passiveInspectors ?? [];
    this.onPassiveFindings = options.onPassiveFindings;
  }

  async send(request: ProbeRequest): Promise<ProbeExchange> {
    if (this.stage === 'prod' && !READ_ONLY_METHODS.has(request.method)) {
      throw new SectestError(
        `Stage guardrail blocked ${request.method} ${request.path} in prod stage (only GET, HEAD, OPTIONS are allowed)`,
        'STAGE_GUARDRAIL_VIOLATION',
        2,
      );
    }

    await this.semaphore.acquire();
    try {
      if (this.delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, this.delayMs));
      }

      const targetPath = request.path.startsWith('/')
        ? request.path
        : `/${request.path}`;
      const baseUrlObj = new URL(`${this.baseUrl}${targetPath}`);
      if (request.query) {
        for (const [key, value] of Object.entries(request.query)) {
          baseUrlObj.searchParams.set(key, value);
        }
      }
      let finalUrl = baseUrlObj.toString();
      if (request.rawQuery) {
        const cleanRaw = request.rawQuery.replace(/^[?&]+/, '');
        if (cleanRaw.length > 0) {
          finalUrl += baseUrlObj.search ? `&${cleanRaw}` : `?${cleanRaw}`;
        }
      }

      const outgoingHeaders: Record<string, string> = {
        'User-Agent': this.userAgent,
        Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
        ...(request.headers ?? {}),
      };

      const started = performance.now();
      let res: Response;
      try {
        res = await fetch(finalUrl, {
          method: request.method,
          headers: outgoingHeaders,
          body:
            request.method === 'GET' || request.method === 'HEAD'
              ? undefined
              : request.body,
          redirect: 'manual',
          signal: AbortSignal.timeout(this.timeoutMs),
        });
      } catch (err) {
        const errCode = extractErrorCode(err);
        const msg = extractErrorMessage(err);
        if (errCode && TLS_ERROR_CODES.has(errCode)) {
          throw new SectestError(
            `TLS certificate verification failed for ${redactUrl(finalUrl)} [${errCode}]: ${msg}`,
            'TLS_VERIFICATION_FAILED',
            2,
          );
        }
        throw new SectestError(
          `HTTP probe failed for ${request.method} ${redactUrl(finalUrl)}: ${msg}`,
          'TRANSPORT_ERROR',
          2,
        );
      }

      const durationMs = Math.round(performance.now() - started);
      const rawHeaders: Record<string, string> = {};
      res.headers.forEach((value, key) => {
        rawHeaders[key.toLowerCase()] = value;
      });

      const rawBodyFull = await res.text();
      const rawBody =
        rawBodyFull.length > MAX_INSPECT_BODY_BYTES
          ? rawBodyFull.slice(0, MAX_INSPECT_BODY_BYTES)
          : rawBodyFull;

      const exchange: ProbeExchange = {
        request: {
          method: request.method,
          url: redactUrl(finalUrl),
          headers: redactHeaders(outgoingHeaders),
        },
        response: {
          status: res.status,
          statusText: res.statusText,
          headers: redactHeaders(rawHeaders),
          bodyExcerpt: rawBody ? redactText(rawBody, 300) : undefined,
        },
        rawBody,
        rawHeaders,
        durationMs,
      };

      if (this.passiveInspectors.length > 0 && this.onPassiveFindings) {
        const passiveFindings: RawFinding[] = [];
        for (const inspector of this.passiveInspectors) {
          passiveFindings.push(...inspector.inspect(exchange, request.operation));
        }
        if (passiveFindings.length > 0) {
          this.onPassiveFindings(passiveFindings);
        }
      }

      return exchange;
    } finally {
      this.semaphore.release();
    }
  }
}
