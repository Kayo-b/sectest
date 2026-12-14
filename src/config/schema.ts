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

const EnvVarNameSchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z_][A-Za-z0-9_]*$/, 'Must be a valid environment variable name (e.g. MY_API_TOKEN)');

const UrlOrEnvTemplateSchema = z
  .string()
  .trim()
  .min(1)
  .refine(
    (v) =>
      v.startsWith('http://') ||
      v.startsWith('https://') ||
      /\$\{[A-Za-z_][A-Za-z0-9_]*\}/.test(v),
    'Must be an http(s):// URL or contain an ${ENV_VAR} placeholder',
  );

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

export const DeclaredAuthSchemeSchema = z.enum(['api-key', 'bearer', 'basic']);

function normalizeContractPath(p: string): string {
  if (p === '/') return '/';
  return p.replace(/\/+$/, '');
}

export function pathMatchesSegmentPrefix(pathValue: string, prefix: string): boolean {
  const normalizedPath = normalizeContractPath(pathValue);
  const normalizedPrefix = normalizeContractPath(prefix);
  if (normalizedPrefix === '/') {
    return normalizedPath.startsWith('/');
  }
  return (
    normalizedPath === normalizedPrefix ||
    normalizedPath.startsWith(`${normalizedPrefix}/`)
  );
}

export function formatDeclaredAuthSelector(entry: {
  operationId?: string;
  method?: string;
  path?: string;
  pathPrefix?: string;
}): string {
  if (entry.operationId) return `operationId=${entry.operationId}`;
  if (entry.method && entry.path) return `${entry.method} ${entry.path}`;
  if (entry.pathPrefix) return `pathPrefix=${entry.pathPrefix}`;
  return '<unknown selector>';
}

export const DeclaredAuthEntrySchema = z
  .object({
    operationId: z.string().trim().min(1).optional(),
    method: HttpMethodSchema.optional(),
    path: z.string().trim().min(1).startsWith('/', 'Path must start with "/"').optional(),
    pathPrefix: z
      .string()
      .trim()
      .min(1)
      .startsWith('/', 'pathPrefix must start with "/"')
      .optional(),
    scheme: DeclaredAuthSchemeSchema,
    header: z.string().trim().min(1).optional(),
    reason: z.string().trim().min(1, 'Declared auth entry requires a non-empty reason'),
  })
  .strict()
  .superRefine((entry, ctx) => {
    const hasOpId = Boolean(entry.operationId);
    const hasMethod = Boolean(entry.method);
    const hasPath = Boolean(entry.path);
    const hasMethodAndPath = hasMethod && hasPath;
    const hasPrefix = Boolean(entry.pathPrefix);

    if (hasMethod !== hasPath) {
      ctx.addIssue({
        code: 'custom',
        path: hasMethod ? ['path'] : ['method'],
        message: 'Declared auth entry must provide both method and path together',
      });
    }

    const selectorCount = [hasOpId, hasMethodAndPath, hasPrefix].filter(Boolean).length;
    if (selectorCount !== 1 && hasMethod === hasPath) {
      ctx.addIssue({
        code: 'custom',
        path: [],
        message:
          'Declared auth entry must specify exactly one selector: operationId, method and path, or pathPrefix',
      });
    }

    if (entry.scheme === 'api-key' && !entry.header) {
      ctx.addIssue({
        code: 'custom',
        path: ['header'],
        message: 'Declared auth entry with scheme "api-key" requires a non-empty header name',
      });
    }

    if (entry.scheme !== 'api-key' && entry.header !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['header'],
        message: `Declared auth header is only valid for scheme "api-key" (got "${entry.scheme}")`,
      });
    }
  });

export const BaselineEntrySchema = z
  .object({
    ruleId: z.string().trim().min(1),
    operationId: z.string().trim().min(1).optional(),
    method: HttpMethodSchema.optional(),
    path: z.string().min(1).startsWith('/').optional(),
    persona: z.string().trim().min(1).optional(),
    reason: z.string().trim().min(1, 'Baseline suppression requires a non-empty reason'),
    expires: IsoDateSchema,
  })
  .refine(
    (entry) => Boolean(entry.operationId) || Boolean(entry.method && entry.path),
    {
      message: 'Baseline entry must specify either operationId or both method and path',
    },
  );

const PersonaMetaFields = {
  tenant: z.string().trim().min(1).optional(),
  role: z.string().trim().min(1).optional(),
};

export const BearerEnvPersonaSchema = z
  .object({
    type: z.literal('bearer-env'),
    env: EnvVarNameSchema,
    headerName: z.string().trim().min(1).default('Authorization'),
    headerPrefix: z.string().default('Bearer '),
    ...PersonaMetaFields,
  })
  .strict();

export const ApiKeyEnvPersonaSchema = z
  .object({
    type: z.literal('api-key-env'),
    in: z.enum(['header', 'query', 'cookie']).default('header'),
    name: z.string().trim().min(1).default('X-Api-Key'),
    env: EnvVarNameSchema,
    ...PersonaMetaFields,
  })
  .strict();

export const BasicEnvPersonaSchema = z
  .object({
    type: z.literal('basic-env'),
    usernameEnv: EnvVarNameSchema,
    passwordEnv: EnvVarNameSchema,
    ...PersonaMetaFields,
  })
  .strict();

export const OAuth2ClientCredentialsPersonaSchema = z
  .object({
    type: z.literal('oauth2-client-credentials'),
    tokenUrl: UrlOrEnvTemplateSchema,
    clientIdEnv: EnvVarNameSchema,
    clientSecretEnv: EnvVarNameSchema,
    scope: z.string().trim().min(1).optional(),
    audience: z.string().trim().min(1).optional(),
    headerName: z.string().trim().min(1).default('Authorization'),
    headerPrefix: z.string().default('Bearer '),
    ...PersonaMetaFields,
  })
  .strict();

export const HttpLoginPersonaSchema = z
  .object({
    type: z.literal('http-login'),
    url: UrlOrEnvTemplateSchema,
    method: z.enum(['POST', 'PUT']).default('POST'),
    body: z.record(z.string(), z.unknown()).default({}),
    bodyEnv: z.record(z.string(), EnvVarNameSchema).default({}),
    headers: z.record(z.string(), z.string()).default({}),
    tokenPath: z.string().trim().min(1).default('access_token'),
    headerName: z.string().trim().min(1).default('Authorization'),
    headerPrefix: z.string().default('Bearer '),
    ...PersonaMetaFields,
  })
  .strict();

export const CustomPersonaSchema = z
  .object({
    type: z.literal('custom'),
    provider: z.string().trim().min(1),
    config: z.record(z.string(), z.unknown()).default({}),
    ...PersonaMetaFields,
  })
  .strict();

export const PersonaSchema = z.discriminatedUnion('type', [
  BearerEnvPersonaSchema,
  ApiKeyEnvPersonaSchema,
  BasicEnvPersonaSchema,
  OAuth2ClientCredentialsPersonaSchema,
  HttpLoginPersonaSchema,
  CustomPersonaSchema,
]);

export const TenantFixtureSchema = z
  .object({
    params: z.record(z.string(), z.string()).default({}),
    forbiddenLeakMarkers: z
      .array(z.string().min(4, 'forbiddenLeakMarkers entries must be at least 4 characters'))
      .default([]),
  })
  .strict();

export const AuthzDenyClassificationSchema = z.enum([
  'cross-tenant',
  'privilege-escalation',
]);

export const AuthzDenyAssertionSchema = z
  .object({
    persona: z.string().trim().min(1),
    classification: AuthzDenyClassificationSchema.default('cross-tenant'),
    expectStatus: z
      .array(z.number().int().min(100).max(599))
      .min(1)
      .optional(),
  })
  .strict();

export const AuthzRuleSchema = z
  .object({
    operationId: z.string().trim().min(1).optional(),
    method: HttpMethodSchema.optional(),
    path: z.string().min(1).startsWith('/').optional(),
    targetTenant: z.string().trim().min(1).optional(),
    pathParams: z.record(z.string(), z.string()).default({}),
    query: z.record(z.string(), z.string()).default({}),
    headers: z.record(z.string(), z.string()).default({}),
    body: z.unknown().optional(),
    allow: z.array(z.string().trim().min(1)).default([]),
    verifyAllow: z.boolean().default(true),
    deny: z.array(AuthzDenyAssertionSchema).default([]),
  })
  .strict()
  .refine(
    (rule) => Boolean(rule.operationId) || Boolean(rule.method && rule.path),
    {
      message: 'Authz rule must specify either operationId or both method and path',
    },
  )
  .refine(
    (rule) => rule.allow.length > 0 || rule.deny.length > 0,
    {
      message: 'Authz rule must specify at least one allow or deny assertion',
    },
  );

export const AuthzConfigSchema = z
  .object({
    tenants: z.record(z.string(), TenantFixtureSchema).default({}),
    reportUnmappedOperations: z.boolean().default(true),
    rules: z.array(AuthzRuleSchema).default([]),
  })
  .strict();

export const InputProbeKindSchema = z.enum([
  'nul-byte',
  'length-limit',
  'type-confusion',
]);

export const InputConfigSchema = z
  .object({
    persona: z.string().trim().min(1).optional(),
    defaultMaxLength: z.number().int().min(16).max(65_536).default(16_384),
    maxProbesPerOperation: z.number().int().min(1).max(100).default(12),
    probes: z
      .array(InputProbeKindSchema)
      .min(1)
      .default(['nul-byte', 'length-limit', 'type-confusion']),
    excludeOperations: z.array(z.string().trim().min(1)).default([]),
  })
  .strict();

export const ZapModeSchema = z.enum(['passive', 'active']);
export const ZapRunnerSchema = z.enum(['docker', 'local']);

export const ZapConfigSchema = z
  .object({
    mode: ZapModeSchema.default('passive'),
    runner: ZapRunnerSchema.default('docker'),
    image: z.string().trim().min(1).default('ghcr.io/zaproxy/zaproxy:stable'),
    binaryPath: z.string().trim().min(1).default('zap.sh'),
    persona: z.string().trim().min(1).optional(),
    timeoutMs: z.number().int().min(5_000).max(3_600_000).default(300_000),
    maxRuleDurationInMins: z.number().int().min(1).max(60).default(2),
    excludePluginIds: z.array(z.string().trim().min(1)).default([]),
  })
  .strict();

export const BrowserConfigSchema = z
  .object({
    baseUrl: z
      .string()
      .trim()
      .url('browser.baseUrl must be a valid URL')
      .refine(
        (u) => u.startsWith('http://') || u.startsWith('https://'),
        'browser.baseUrl must use http:// or https://',
      )
      .optional(),
    routes: z.array(z.string().trim().min(1).startsWith('/', 'Browser routes must start with "/"')).default([]),
    storageStatePath: z.string().trim().min(1).optional(),
    sessionCookiePatterns: z.array(z.string().trim().min(1)).default([]),
    timeoutMs: z.number().int().min(1_000).max(120_000).default(15_000),
  })
  .strict();

export const HarConfigSchema = z
  .object({
    file: z.string().trim().min(1).optional(),
    includeHosts: z.array(z.string().trim().min(1)).default([]),
    excludePathPatterns: z.array(z.string().trim().min(1)).default([]),
    detectShadowEndpoints: z.boolean().default(true),
    replayUnauthenticated: z.boolean().default(true),
    replayAsPersonas: z.array(z.string().trim().min(1)).default([]),
    replayMutating: z.boolean().default(false),
    maxReplayRequests: z.number().int().min(1).max(200).default(30),
  })
  .strict();

export const ExploratoryConfigSchema = z
  .object({
    baseUrl: z
      .string()
      .trim()
      .url('exploratory.baseUrl must be a valid URL')
      .refine(
        (u) => u.startsWith('http://') || u.startsWith('https://'),
        'exploratory.baseUrl must use http:// or https://',
      )
      .default('http://localhost:11434/v1'),
    model: z.string().trim().min(1).default('qwen4:35b-a3b-nvfp4'),
    apiKeyEnv: EnvVarNameSchema.optional(),
    maxSteps: z.number().int().min(1).max(50).default(15),
    maxRequests: z.number().int().min(1).max(100).default(30),
    timeoutMs: z.number().int().min(5_000).max(600_000).default(60_000),
    temperature: z.number().min(0).max(2).default(0.2),
    traceOut: z.string().trim().min(1).optional(),
    focus: z
      .array(z.string().trim().min(1))
      .default([
        'bola-idor',
        'bfla-privilege-escalation',
        'mass-assignment',
        'business-logic',
      ]),
  })
  .strict();

export const ContractSchema = z
  .object({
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
    declaredAuth: z.array(DeclaredAuthEntrySchema).default([]),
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
    personas: z.record(z.string(), PersonaSchema).default({}),
    authz: AuthzConfigSchema.optional(),
    input: InputConfigSchema.optional(),
    zap: ZapConfigSchema.optional(),
    browser: BrowserConfigSchema.optional(),
    har: HarConfigSchema.optional(),
    exploratory: ExploratoryConfigSchema.optional(),
  })
  .superRefine((contract, ctx) => {
    const personas = contract.personas;

    contract.declaredAuth.forEach((entry, idx) => {
      for (const pub of contract.publicRoutes) {
        const directMatch =
          entry.method &&
          entry.path &&
          entry.method === pub.method &&
          normalizeContractPath(entry.path) === normalizeContractPath(pub.path);
        const prefixMatch =
          entry.pathPrefix !== undefined &&
          pathMatchesSegmentPrefix(pub.path, entry.pathPrefix);
        if (directMatch || prefixMatch) {
          ctx.addIssue({
            code: 'custom',
            path: ['declaredAuth', idx],
            message: `declaredAuth entry (${formatDeclaredAuthSelector(entry)}) conflicts with publicRoutes entry (${pub.method} ${pub.path})`,
          });
        }
      }
    });

    if (contract.input?.persona && !(contract.input.persona in personas)) {
      ctx.addIssue({
        code: 'custom',
        path: ['input', 'persona'],
        message: `Unknown input.persona "${contract.input.persona}" (not declared in personas)`,
      });
    }

    if (contract.zap?.persona && !(contract.zap.persona in personas)) {
      ctx.addIssue({
        code: 'custom',
        path: ['zap', 'persona'],
        message: `Unknown zap.persona "${contract.zap.persona}" (not declared in personas)`,
      });
    }

    contract.har?.replayAsPersonas.forEach((personaName, idx) => {
      if (!(personaName in personas)) {
        ctx.addIssue({
          code: 'custom',
          path: ['har', 'replayAsPersonas', idx],
          message: `Unknown har.replayAsPersonas persona "${personaName}" (not declared in personas)`,
        });
      }
    });

    const authz = contract.authz;
    if (!authz) return;

    const tenants = authz.tenants;
    authz.rules.forEach((rule, ruleIdx) => {
      if (rule.targetTenant && !(rule.targetTenant in tenants)) {
        ctx.addIssue({
          code: 'custom',
          path: ['authz', 'rules', ruleIdx, 'targetTenant'],
          message: `Unknown targetTenant "${rule.targetTenant}" (not declared in authz.tenants)`,
        });
      }

      rule.allow.forEach((personaName, allowIdx) => {
        if (!(personaName in personas)) {
          ctx.addIssue({
            code: 'custom',
            path: ['authz', 'rules', ruleIdx, 'allow', allowIdx],
            message: `Unknown persona "${personaName}" (not declared in personas)`,
          });
        }
      });

      rule.deny.forEach((denyEntry, denyIdx) => {
        if (!(denyEntry.persona in personas)) {
          ctx.addIssue({
            code: 'custom',
            path: ['authz', 'rules', ruleIdx, 'deny', denyIdx, 'persona'],
            message: `Unknown persona "${denyEntry.persona}" (not declared in personas)`,
          });
        }
      });
    });
  });

export type PublicRouteConfig = z.infer<typeof PublicRouteSchema>;
export type DeclaredAuthScheme = z.infer<typeof DeclaredAuthSchemeSchema>;
export type DeclaredAuthEntryConfig = z.infer<typeof DeclaredAuthEntrySchema>;
export type BaselineEntryConfig = z.infer<typeof BaselineEntrySchema>;
export type PersonaConfig = z.infer<typeof PersonaSchema>;
export type TenantFixtureConfig = z.infer<typeof TenantFixtureSchema>;
export type AuthzDenyClassification = z.infer<typeof AuthzDenyClassificationSchema>;
export type AuthzDenyAssertion = z.infer<typeof AuthzDenyAssertionSchema>;
export type AuthzRuleConfig = z.infer<typeof AuthzRuleSchema>;
export type AuthzConfig = z.infer<typeof AuthzConfigSchema>;
export type InputProbeKind = z.infer<typeof InputProbeKindSchema>;
export type InputConfig = z.infer<typeof InputConfigSchema>;
export type ZapMode = z.infer<typeof ZapModeSchema>;
export type ZapRunner = z.infer<typeof ZapRunnerSchema>;
export type ZapConfig = z.infer<typeof ZapConfigSchema>;
export type BrowserConfig = z.infer<typeof BrowserConfigSchema>;
export type HarConfig = z.infer<typeof HarConfigSchema>;
export type ExploratoryConfig = z.infer<typeof ExploratoryConfigSchema>;
export type RawDomainContract = z.infer<typeof ContractSchema>;

export interface ResolvedDomainContract extends Omit<RawDomainContract, 'stage'> {
  stage: Stage;
  configPath: string;
  resolvedOpenApiPath: string;
  resolvedHarPath?: string;
  resolvedTraceOutPath?: string;
}
