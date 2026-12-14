import YAML from 'yaml';
import { describe, expect, it } from 'vitest';
import {
  buildZapPlan,
  ZAP_AUTH_HEADER_ENV,
  ZAP_AUTH_VALUE_ENV,
} from '../src/checks/external/zap-plan.js';
import {
  mapZapRiskToSeverity,
  parseZapReport,
} from '../src/checks/external/zap-parser.js';
import type { ZapConfig } from '../src/config/schema.js';
import type { TargetSurface } from '../src/surface/types.js';
import { REDACTED } from '../src/http/redactor.js';

const baseZapConfig: ZapConfig = {
  mode: 'passive',
  runner: 'docker',
  image: 'ghcr.io/zaproxy/zaproxy:stable',
  binaryPath: 'zap.sh',
  timeoutMs: 300_000,
  maxRuleDurationInMins: 2,
  excludePluginIds: [],
};

const sampleSurface: TargetSurface = {
  targetName: 'b2b-api',
  baseUrl: 'https://staging.example.com',
  openApiPath: '/tmp/openapi.yaml',
  openApiVersion: '3.0.3',
  securitySchemes: {},
  operations: [
    {
      method: 'GET',
      pathTemplate: '/v1/accounts/{accountId}/users',
      resolvedPath: '/v1/accounts/11111111-1111-4111-8111-111111111111/users',
      operationId: 'listAccountUsers',
      effectiveSecurity: [],
      effectiveAuth: { source: 'spec', schemes: [] },
      isDeclaredPublic: false,
      parameters: [],
      tags: [],
    },
    {
      method: 'GET',
      pathTemplate: '/health',
      resolvedPath: '/health',
      operationId: 'getHealth',
      effectiveSecurity: [],
      effectiveAuth: { source: 'spec', schemes: [] },
      isDeclaredPublic: true,
      parameters: [],
      tags: [],
    },
  ],
};

describe('buildZapPlan', () => {
  it('generates OpenAPI-scoped passive plan without spider or activeScan jobs and without inline secrets', () => {
    const yamlText = buildZapPlan({
      targetName: 'b2b-api',
      targetUrl: 'https://staging.example.com',
      openApiRef: '/zap/wrk/openapi.yaml',
      isOpenApiUrl: false,
      reportDir: '/zap/wrk',
      reportFile: 'zap-report.json',
      config: baseZapConfig,
      hasAuthHeader: true,
    });

    const parsed = YAML.parse(yamlText) as {
      env: { contexts: Array<{ name: string; urls: string[] }> };
      jobs: Array<{ type: string; parameters?: Record<string, unknown> }>;
    };

    expect(parsed.env.contexts[0]?.name).toBe('b2b-api');
    const jobTypes = parsed.jobs.map((j) => j.type);
    expect(jobTypes).toEqual(['replacer', 'openapi', 'passiveScan-wait', 'report']);
    expect(jobTypes).not.toContain('spider');
    expect(jobTypes).not.toContain('spiderAjax');
    expect(jobTypes).not.toContain('activeScan');

    // Auth uses env placeholders only
    expect(yamlText).toContain(`\${${ZAP_AUTH_HEADER_ENV}}`);
    expect(yamlText).toContain(`\${${ZAP_AUTH_VALUE_ENV}}`);
  });

  it('includes bounded activeScan job when mode is active and omits replacer when unauthenticated', () => {
    const yamlText = buildZapPlan({
      targetName: 'b2b-api',
      targetUrl: 'https://staging.example.com',
      openApiRef: 'https://staging.example.com/openapi.yaml',
      isOpenApiUrl: true,
      reportDir: '/tmp/out',
      reportFile: 'zap-report.json',
      config: {
        ...baseZapConfig,
        mode: 'active',
        maxRuleDurationInMins: 3,
        excludePluginIds: ['10027'],
      },
      hasAuthHeader: false,
    });

    const parsed = YAML.parse(yamlText) as {
      jobs: Array<{
        type: string;
        parameters?: Record<string, unknown>;
        policyDefinition?: { rules: Array<{ id: number; threshold: string }> };
      }>;
    };

    const jobTypes = parsed.jobs.map((j) => j.type);
    expect(jobTypes).toEqual(['openapi', 'passiveScan-wait', 'activeScan', 'report']);
    const activeJob = parsed.jobs.find((j) => j.type === 'activeScan');
    expect(activeJob?.parameters?.maxRuleDurationInMins).toBe(3);
    expect(activeJob?.policyDefinition?.rules).toEqual([{ id: 10027, threshold: 'off' }]);
  });
});

describe('parseZapReport', () => {
  it('maps risk codes, matches OpenAPI path templates, excludes plugins, and redacts secrets', () => {
    expect(mapZapRiskToSeverity('3')).toBe('high');
    expect(mapZapRiskToSeverity('2')).toBe('medium');
    expect(mapZapRiskToSeverity('1')).toBe('low');
    expect(mapZapRiskToSeverity('0')).toBe('info');

    const findings = parseZapReport(
      {
        site: [
          {
            '@name': 'https://staging.example.com',
            alerts: [
              {
                pluginid: '10038',
                name: 'Content Security Policy (CSP) Header Not Set',
                riskcode: '2',
                cweid: '693',
                solution: '<p>Set a strict CSP header.</p>',
                instances: [
                  {
                    uri: 'https://staging.example.com/v1/accounts/11111111-1111-4111-8111-111111111111/users?api_key=raw-secret-999',
                    method: 'GET',
                    evidence: 'Authorization: Bearer raw-bearer-token-1234',
                  },
                ],
              },
              {
                pluginid: '10027',
                name: 'Information Disclosure - Suspicious Comments',
                riskcode: '0',
                instances: [
                  {
                    uri: 'https://staging.example.com/health',
                    method: 'GET',
                  },
                ],
              },
            ],
          },
        ],
      },
      sampleSurface,
      ['10027'],
    );

    expect(findings).toHaveLength(1);
    const f = findings[0]!;
    expect(f.ruleId).toBe('zap.10038');
    expect(f.layer).toBe('external');
    expect(f.severity).toBe('medium');
    expect(f.operation).toEqual({
      method: 'GET',
      path: '/v1/accounts/{accountId}/users',
      operationId: 'listAccountUsers',
    });
    expect(f.tags).toContain('cwe-693');
    expect(f.remediation).toBe('Set a strict CSP header.');
    expect(f.evidence.request?.url).not.toContain('raw-secret-999');
    expect(String(f.evidence.details?.evidence)).not.toContain('raw-bearer-token-1234');
    expect(String(f.evidence.details?.evidence)).toContain(REDACTED);
  });
});
