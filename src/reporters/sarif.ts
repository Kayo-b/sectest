import type { Reporter, RunReport, Severity } from '../engine/types.js';

function mapSeverityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'note';
  }
}

export const sarifReporter: Reporter = {
  format: 'sarif',

  render(report: RunReport): string {
    const ruleMap = new Map<
      string,
      {
        id: string;
        shortDescription: { text: string };
        help: { text: string };
        properties: { tags: string[]; severity: Severity };
      }
    >();

    for (const f of report.findings) {
      if (!ruleMap.has(f.ruleId)) {
        ruleMap.set(f.ruleId, {
          id: f.ruleId,
          shortDescription: { text: f.ruleId },
          help: { text: f.remediation },
          properties: {
            tags: f.tags,
            severity: f.severity,
          },
        });
      }
    }

    const sarif = {
      $schema:
        'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'sectest',
              version: report.toolVersion,
              rules: Array.from(ruleMap.values()),
            },
          },
          results: report.findings.map((f) => ({
            ruleId: f.ruleId,
            level: mapSeverityToSarifLevel(f.severity),
            message: { text: f.message },
            locations: [
              {
                logicalLocations: [
                  {
                    name: `${f.operation.method} ${f.operation.path}`,
                    fullyQualifiedName: `${report.summary.targetName}:${f.operation.method}:${f.operation.path}`,
                    kind: 'operation',
                  },
                ],
              },
            ],
            partialFingerprints: {
              primaryLocationLineHash: f.fingerprint,
            },
            ...(f.status === 'suppressed'
              ? {
                  suppressions: [
                    {
                      kind: 'inSource',
                      justification: `${f.suppression?.reason ?? 'Baselined'} (expires ${f.suppression?.expires ?? ''})`,
                    },
                  ],
                }
              : {}),
            properties: {
              severity: f.severity,
              layer: f.layer,
              operationId: f.operation.operationId,
              ...(f.authSource ? { authSource: f.authSource } : {}),
              remediation: f.remediation,
              evidence: f.evidence,
            },
          })),
        },
      ],
    };

    return JSON.stringify(sarif, null, 2);
  },
};
