import { z } from 'zod';
import { ALL_HTTP_METHODS, type HttpMethod } from '../surface/types.js';
import type { Severity, Stage } from '../engine/types.js';

const HttpMethodSchema = z
  .string()
  .transform((v) => v.trim().toUpperCase())
  .refine(
    (v): v is HttpMethod => (ALL_HTTP_METHODS as readonly string[]).includes(v),
    { message: `Method must be one of: ${ALL_HTTP_METHODS.join(', ')}` },
  );

const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']) satisfies z.ZodType<Severity>;
const StageSchema = z.enum(['prod', 'test']) satisfies z.ZodType<Stage>;

const IsoDateSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, 'Must be an ISO-8601 date (YYYY-MM-DD)')
  .refine((val) => {
    const parsed = new Date(`${val}T00:00:00.000Z`);
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(val);
  }, 'Must be a valid calendar date');

export const PublicRouteSchema = z.object({
  method: HttpMethodSchema,
  path: z.string().min(1).startsWith('/', 'Path must start with "/"'),
  reason: z.string().trim().min(1, 'Public route allowlist requires a non-empty reason'),
});

export const BaselineEntrySchema = z
  .object({
    ruleId: z.string().trim().min(1),
    operationId: z.string().trim().min(1).optional(),
    method: HttpMethodSchema.optional(),
    path: z.string().min(1).startsWith('/').optional(),
    reason: z.string().trim().min(1, 'Baseline suppression requires a non-empty reason'),
    expires: IsoDateSchema,
  })
  .refine(
    (entry) => Boolean(entry.operationId) || Boolean(entry.method && entry.path),
    {
      message: 'Baseline entry must specify either operationId or both method and path',
    },
  );

export const ContractSchema = z.object({
  target: z.object({
    name: z.string().trim().min(1),
    openapi: z.string().trim().min(1),
    baseUrl: z
      .string()
      .trim()
      .url('baseUrl must be a valid URL')
      .refine(
        (u) => u.startsWith('http://') || u.startsWith('https://'),
        'baseUrl must use http:// or https://',
      ),
  }),
  stage: StageSchema.optional(),
  publicRoutes: z.array(PublicRouteSchema).default([]),
  pathParams: z.record(z.string(), z.string()).default({}),
  baseline: z.array(BaselineEntrySchema).default([]),
  policy: z
    .object({
      failOn: SeveritySchema.default('high'),
    })
    .default({ failOn: 'high' }),
  http: z
    .object({
      timeoutMs: z.number().int().positive().max(120_000).default(10_000),
      concurrency: z.number().int().min(1).max(50).default(5),
      delayMs: z.number().int().min(0).max(60_000).default(0),
    })
    .default({ timeoutMs: 10_000, concurrency: 5, delayMs: 0 }),
  /** Reserved for Change 2 (authz-matrix-engine) persona definitions. */
  personas: z.record(z.string(), z.unknown()).optional(),
});

export type PublicRouteConfig = z.infer<typeof PublicRouteSchema>;
export type BaselineEntryConfig = z.infer<typeof BaselineEntrySchema>;
export type RawDomainContract = z.infer<typeof ContractSchema>;

export interface ResolvedDomainContract extends Omit<RawDomainContract, 'stage'> {
  stage: Stage;
  configPath: string;
  resolvedOpenApiPath: string;
}
