import fs from 'node:fs/promises';
import path from 'node:path';
import type { HarConfig } from '../config/schema.js';
import { SectestError } from '../engine/types.js';
import {
  isSensitiveHeaderName,
  redactHeaders,
  redactText,
  redactUrl,
} from '../http/redactor.js';
import { matchZapUrlToSurface } from '../checks/external/zap-parser.js';
import {
  ALL_HTTP_METHODS,
  type HttpMethod,
  type TargetSurface,
} from '../surface/types.js';
import type { HarTrafficSummary, NormalizedHarEntry } from './types.js';

const STATIC_ASSET_EXT_PATTERN =
  /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf)$/i;

const SENSITIVE_QUERY_PATTERN =
  /(token|secret|key|auth|password|passwd|credential|session|jwt)/i;

const REPLAY_SAFE_HEADERS = new Set([
  'accept',
  'accept-language',
  'content-type',
  'x-requested-with',
]);

interface RawHarHeader {
  name?: string;
  value?: string;
}

interface RawHarEntry {
  request?: {
    method?: string;
    url?: string;
    headers?: RawHarHeader[];
    cookies?: Array<{ name?: string; value?: string }>;
    postData?: {
      mimeType?: string;
      text?: string;
    };
  };
  response?: {
    status?: number;
    statusText?: string;
    headers?: RawHarHeader[];
    content?: {
      mimeType?: string;
      text?: string;
      encoding?: string;
    };
  };
  time?: number;
}

interface RawHarDocument {
  log?: {
    version?: string;
    entries?: RawHarEntry[];
  };
}

function normalizePath(p: string): string {
  if (!p || p === '/') return '/';
  return p.replace(/\/+$/, '');
}

function normalizeMethod(raw: string | undefined): HttpMethod | undefined {
  if (!raw) return undefined;
  const upper = raw.trim().toUpperCase();
  return (ALL_HTTP_METHODS as readonly string[]).includes(upper)
    ? (upper as HttpMethod)
    : undefined;
}

function headerArrayToRecord(list: RawHarHeader[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!Array.isArray(list)) return out;
  for (const h of list) {
    if (!h?.name || h.name.startsWith(':')) continue;
    out[h.name.toLowerCase()] = h.value ?? '';
  }
  return out;
}

function decodeResponseText(content: { text?: string; encoding?: string } | undefined): string {
  if (!content?.text) return '';
  if (content.encoding === 'base64') {
    try {
      return Buffer.from(content.text, 'base64').toString('utf8');
    } catch {
      return '';
    }
  }
  return content.text;
}

export async function loadHarTraffic(
  harFilePath: string,
  surface: TargetSurface,
  harConfig?: HarConfig,
): Promise<HarTrafficSummary> {
  const absPath = path.resolve(harFilePath);
  let rawText: string;
  try {
    rawText = await fs.readFile(absPath, 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SectestError(
      `Unable to read HAR file "${absPath}": ${msg}`,
      'HAR_READ_ERROR',
      2,
    );
  }

  let doc: RawHarDocument;
  try {
    doc = JSON.parse(rawText) as RawHarDocument;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SectestError(
      `Invalid HAR JSON in "${absPath}": ${msg}`,
      'HAR_PARSE_ERROR',
      2,
    );
  }

  if (!doc || !doc.log || !Array.isArray(doc.log.entries)) {
    throw new SectestError(
      `Invalid HAR 1.2 structure in "${absPath}": expected log.entries array`,
      'HAR_PARSE_ERROR',
      2,
    );
  }

  const allowedHosts = new Set<string>();
  try {
    allowedHosts.add(new URL(surface.baseUrl).host.toLowerCase());
  } catch {
    // ignore
  }
  for (const host of harConfig?.includeHosts ?? []) {
    allowedHosts.add(host.toLowerCase());
  }

  const excludePatterns = (harConfig?.excludePathPatterns ?? []).map((p) => new RegExp(p));
  const entries: NormalizedHarEntry[] = [];
  const shadowSeen = new Set<string>();
  const shadowEndpoints: Array<{ method: HttpMethod; path: string }> = [];

  for (const raw of doc.log.entries) {
    const method = normalizeMethod(raw.request?.method);
    const rawUrl = raw.request?.url;
    if (!method || !rawUrl) continue;

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      continue;
    }

    if (allowedHosts.size > 0 && !allowedHosts.has(parsedUrl.host.toLowerCase())) {
      continue;
    }

    const pathname = normalizePath(parsedUrl.pathname);
    if (STATIC_ASSET_EXT_PATTERN.test(pathname)) {
      continue;
    }
    if (excludePatterns.some((re) => re.test(pathname))) {
      continue;
    }

    const reqHeadersRaw = headerArrayToRecord(raw.request?.headers);
    const resHeadersRaw = headerArrayToRecord(raw.response?.headers);

    const hasHeaderAuth = Object.entries(reqHeadersRaw).some(
      ([name, val]) => isSensitiveHeaderName(name) && val.trim().length > 0,
    );
    const hasCookieAuth =
      Array.isArray(raw.request?.cookies) && raw.request.cookies.length > 0;
    const hasQueryAuth = Array.from(parsedUrl.searchParams.entries()).some(
      ([k, v]) => SENSITIVE_QUERY_PATTERN.test(k) && v.trim().length > 0,
    );
    const hadAuthentication = hasHeaderAuth || hasCookieAuth || hasQueryAuth;

    // Build replay path stripping any sensitive query params
    const replayParams = new URLSearchParams();
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      if (!SENSITIVE_QUERY_PATTERN.test(k)) {
        replayParams.append(k, v);
      }
    }
    const replaySearch = replayParams.toString();
    const replayPath = replaySearch ? `${pathname}?${replaySearch}` : pathname;

    const replayHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(reqHeadersRaw)) {
      if (REPLAY_SAFE_HEADERS.has(k) && v.trim().length > 0) {
        replayHeaders[k] = v;
      }
    }

    const matchedRef = matchZapUrlToSurface(rawUrl, method, surface);
    const matchedOperation = surface.operations.find(
      (op) =>
        op.method === matchedRef.method &&
        normalizePath(op.pathTemplate) === normalizePath(matchedRef.path),
    );
    const isShadowEndpoint = !matchedOperation;

    if (isShadowEndpoint) {
      const shadowKey = `${method}|${pathname}`;
      if (!shadowSeen.has(shadowKey)) {
        shadowSeen.add(shadowKey);
        shadowEndpoints.push({ method, path: pathname });
      }
    }

    const rawBody = decodeResponseText(raw.response?.content).slice(0, 256 * 1024);
    const status = raw.response?.status ?? 0;

    entries.push({
      method,
      pathname,
      replayPath,
      matchedPath: matchedOperation ? matchedOperation.pathTemplate : pathname,
      matchedOperation,
      isShadowEndpoint,
      hadAuthentication,
      status,
      requestContentType: raw.request?.postData?.mimeType,
      requestBody: raw.request?.postData?.text,
      replayHeaders,
      exchange: {
        request: {
          method,
          url: redactUrl(rawUrl),
          headers: redactHeaders(reqHeadersRaw),
        },
        response: {
          status,
          statusText: raw.response?.statusText ?? '',
          headers: redactHeaders(resHeadersRaw),
          bodyExcerpt: rawBody ? redactText(rawBody, 300) : undefined,
        },
        rawBody,
        rawHeaders: resHeadersRaw,
        durationMs: Math.round(raw.time ?? 0),
      },
    });
  }

  return {
    filePath: absPath,
    totalEntries: doc.log.entries.length,
    inScopeEntries: entries.length,
    shadowEndpoints,
    entries,
  };
}
