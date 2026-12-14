import { describe, expect, it } from 'vitest';
import { applyBaselines } from '../src/policy/baseline.js';
import { computeFingerprint } from '../src/policy/fingerprint.js';
import { evaluatePolicyGate } from '../src/policy/gate.js';
import {
  cliReporter,
  jsonReporter,
  junitReporter,
  sarifReporter,
} from '../src/reporters/index.js';
import type { RawFinding, RunReport } from '../src/engine/types.js';
import { REDACTED } from '../src/http/redactor.js';

const sampleRawFindings: RawFinding[] = [
  {
    ruleId: 'auth.missing-credential',
    layer: 'auth',
    severity: 'critical',
    operation: {
      method: 'GET',
      path: '/accounts/{accountId}/users',
      operationId: 'listAccountUsers',
    },
    message: 'Protected operation GET /accounts/{accountId}/users succeeded (200) without credentials',
    remediation: 'Verify gateway authorizer wiring.',
    evidence: {
      request: {
        method: 'GET',
        url: 'https://staging.example.com/accounts/00000000-0000-4000-8000-000000000001/users',
        headers: { Authorization: REDACTED },
      },
      response: {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'application/json' },
      },
    },
    tags: ['prod-safe', 'auth'],
  },
  {
    ruleId: 'hygiene.stack-trace-leak',
    layer: 'hygiene',
    severity: 'medium',
    operation: {
      method: 'GET',
      path: '/legacy/status',
      operationId: 'legacyStatus',
    },
    message: 'Exposed stack trace',
    remediation: 'Return generic error response.',
    evidence: {},
    tags: ['prod-safe', 'hygiene'],
  },
];

describe('policy engine', () => {
  it('computes identical deterministic fingerprints independent of hostnames or trailing slashes', () => {
    const a = computeFingerprint('auth.missing-credential', 'GET', '/accounts/{accountId}/users');
    const b = computeFingerprint('auth.missing-credential', 'GET', '/accounts/{accountId}/users/');
    const c = computeFingerprint('auth.missing-credential', 'POST', '/accounts/{accountId}/users');

    expect(a).toHaveLength(16);
    expect(a).toBe(b);
    expect(a).not.toBe(c);

    // Discriminated fingerprints distinguish multiple personas on the same operation
    const p1 = computeFingerprint(
      'authz.cross-tenant-access',
      'GET',
      '/accounts/{accountId}/users',
      'persona=tenantB_admin|target=tenantA',
    );
    const p2 = computeFingerprint(
      'authz.cross-tenant-access',
      'GET',
      '/accounts/{accountId}/users',
      'persona=tenantB_member|target=tenantA',
    );
    expect(p1).toHaveLength(16);
    expect(p2).toHaveLength(16);
    expect(p1).not.toBe(p2);
  });

  it('matches persona-scoped baseline entries without suppressing other personas', () => {
    const rawMulti: RawFinding[] = [
      {
        ...sampleRawFindings[0]!,
        ruleId: 'authz.cross-tenant-access',
        layer: 'authz',
        persona: 'tenantB_admin',
        targetTenant: 'tenantA',
        subjectKey: 'persona=tenantB_admin|target=tenantA',
      },
      {
        ...sampleRawFindings[0]!,
        ruleId: 'authz.cross-tenant-access',
        layer: 'authz',
        persona: 'tenantB_member',
        targetTenant: 'tenantA',
        subjectKey: 'persona=tenantB_member|target=tenantA',
      },
    ];

    const { findings } = applyBaselines(
      rawMulti,
      [
        {
          ruleId: 'authz.cross-tenant-access',
          operationId: 'listAccountUsers',
          persona: 'tenantB_admin',
          reason: 'Temporary waiver for admin persona',
          expires: '2027-01-01',
        },
      ],
      new Date('2026-12-09T12:00:00Z'),
    );

    expect(findings.find((f) => f.persona === 'tenantB_admin')?.status).toBe('suppressed');
    expect(findings.find((f) => f.persona === 'tenantB_member')?.status).toBe('active');
  });

  it('suppresses matching findings with active baselines and warns on expired baselines', () => {
    const now = new Date('2026-12-09T12:00:00Z');
    const { findings, warnings } = applyBaselines(
      sampleRawFindings,
      [
        {
          ruleId: 'auth.missing-credential',
          operationId: 'listAccountUsers',
          reason: 'Tracked in SEC-101',
          expires: '2027-01-15',
        },
        {
          ruleId: 'hygiene.stack-trace-leak',
          method: 'GET',
          path: '/legacy/status',
          reason: 'Old temporary exception',
          expires: '2026-01-01',
        },
      ],
      now,
    );

    const authFinding = findings.find((f) => f.ruleId === 'auth.missing-credential')!;
    expect(authFinding.status).toBe('suppressed');
    expect(authFinding.suppression).toEqual({
      reason: 'Tracked in SEC-101',
      expires: '2027-01-15',
    });

    const hygieneFinding = findings.find((f) => f.ruleId === 'hygiene.stack-trace-leak')!;
    expect(hygieneFinding.status).toBe('active');

    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.ruleId).toBe('hygiene.stack-trace-leak');

    // Only medium finding is active -> failOn: high should pass (exit 0)
    const gateHigh = evaluatePolicyGate(findings, 'high');
    expect(gateHigh.passed).toBe(true);
    expect(gateHigh.exitCode).toBe(0);
    expect(gateHigh.suppressedFindings).toBe(1);
    expect(gateHigh.activeFindings).toBe(1);

    // failOn: medium should fail (exit 1)
    const gateMedium = evaluatePolicyGate(findings, 'medium');
    expect(gateMedium.passed).toBe(false);
    expect(gateMedium.exitCode).toBe(1);
  });
});

describe('CI reporters', () => {
  const now = new Date('2026-12-09T12:00:00Z');
  const { findings, warnings } = applyBaselines(sampleRawFindings, [], now);
  const gate = evaluatePolicyGate(findings, 'high');

  const report: RunReport = {
    toolVersion: '0.1.0',
    summary: {
      targetName: 'b2b-api',
      baseUrl: 'https://staging.example.com',
      stage: 'prod',
      failOn: 'high',
      startedAt: '2026-12-09T12:00:00.000Z',
      finishedAt: '2026-12-09T12:00:01.000Z',
      durationMs: 1000,
      totalOperations: 3,
      checkedOperations: 2,
      skippedOperations: 1,
      ...gate,
    },
    findings,
    warnings,
    operations: [
      {
        method: 'GET',
        path: '/accounts/{accountId}/users',
        operationId: 'listAccountUsers',
        skipped: false,
        findingCount: 1,
      },
      {
        method: 'GET',
        path: '/legacy/status',
        operationId: 'legacyStatus',
        skipped: false,
        findingCount: 1,
      },
      {
        method: 'DELETE',
        path: '/accounts/{accountId}',
        operationId: 'deleteAccount',
        skipped: true,
        skipReason: 'Skipped non-read-only HTTP method in prod stage',
        findingCount: 0,
      },
    ],
  };

  it('renders CLI, JSON, JUnit XML, and SARIF 2.1.0 with redacted evidence', () => {
    const cli = cliReporter.render(report);
    expect(cli).toContain('b2b-api');
    expect(cli).toContain('auth.missing-credential');
    expect(cli).toContain('Result: FAIL (exit 1)');

    const json = JSON.parse(jsonReporter.render(report)) as RunReport;
    expect(json.summary.exitCode).toBe(1);
    expect(json.findings[0]?.evidence.request?.headers.Authorization).toBe(REDACTED);

    const junit = junitReporter.render(report);
    expect(junit).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(junit).toContain('<testsuite name="b2b-api" tests="3" failures="2" skipped="1"');
    expect(junit).toContain('<failure message=');
    expect(junit).toContain('<skipped message=');

    const sarif = JSON.parse(sarifReporter.render(report)) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{
          ruleId: string;
          level: string;
          partialFingerprints: { primaryLocationLineHash: string };
          properties: { evidence: { request?: { headers: Record<string, string> } } };
        }>;
      }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.name).toBe('sectest');
    expect(sarif.runs[0]?.tool.driver.rules.map((r) => r.id)).toEqual([
      'auth.missing-credential',
      'hygiene.stack-trace-leak',
    ]);
    expect(sarif.runs[0]?.results[0]?.level).toBe('error');
    expect(sarif.runs[0]?.results[1]?.level).toBe('warning');
    expect(sarif.runs[0]?.results[0]?.partialFingerprints.primaryLocationLineHash).toHaveLength(16);
    expect(
      sarif.runs[0]?.results[0]?.properties.evidence.request?.headers.Authorization,
    ).toBe(REDACTED);
  });

  it('includes authSource in JSON, JUnit, and SARIF while preserving stable spec-sourced fingerprints', () => {
    const specRaw: RawFinding = {
      ...sampleRawFindings[0]!,
      authSource: 'spec',
    };
    const contractRaw: RawFinding = {
      ...sampleRawFindings[0]!,
      operation: {
        method: 'GET',
        path: '/business-profiles',
        operationId: 'listProfiles',
      },
      authSource: 'contract',
    };

    const baselineFingerprint = computeFingerprint(
      'auth.missing-credential',
      'GET',
      '/accounts/{accountId}/users',
    );
    const { findings: enriched } = applyBaselines([specRaw, contractRaw], [], now);
    expect(enriched[0]?.fingerprint).toBe(baselineFingerprint);
    expect(enriched[0]?.authSource).toBe('spec');
    expect(enriched[1]?.authSource).toBe('contract');

    const enrichedReport: RunReport = {
      ...report,
      findings: enriched,
      operations: [
        ...report.operations,
        {
          method: 'GET',
          path: '/business-profiles',
          operationId: 'listProfiles',
          skipped: false,
          findingCount: 1,
        },
      ],
    };

    const jsonParsed = JSON.parse(jsonReporter.render(enrichedReport)) as RunReport;
    expect(jsonParsed.findings[1]?.authSource).toBe('contract');

    const junitXml = junitReporter.render(enrichedReport);
    expect(junitXml).toContain('authSource: contract');

    const sarifParsed = JSON.parse(sarifReporter.render(enrichedReport)) as {
      runs: Array<{
        results: Array<{ properties: { authSource?: string } }>;
      }>;
    };
    expect(sarifParsed.runs[0]?.results[0]?.properties.authSource).toBe('spec');
    expect(sarifParsed.runs[0]?.results[1]?.properties.authSource).toBe('contract');
  });
});
