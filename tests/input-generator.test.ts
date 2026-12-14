import { describe, expect, it } from 'vitest';
import {
  buildBaseJsonPayload,
  generateInputProbes,
} from '../src/checks/input/generator.js';
import type { InputConfig } from '../src/config/schema.js';
import type { SurfaceOperation } from '../src/surface/types.js';

const defaultInputConfig: InputConfig = {
  defaultMaxLength: 16384,
  maxProbesPerOperation: 12,
  probes: ['nul-byte', 'length-limit', 'type-confusion'],
  excludeOperations: [],
};

describe('input probe generator', () => {
  it('synthesizes valid base payloads and generates deterministic single-field probes', () => {
    const op: SurfaceOperation = {
      method: 'POST',
      pathTemplate: '/v1/notes/{noteId}',
      resolvedPath: '/v1/notes/0',
      operationId: 'updateNote',
      effectiveSecurity: [],
      effectiveAuth: { source: 'spec', schemes: [] },
      isDeclaredPublic: false,
      parameters: [
        { name: 'noteId', in: 'path', required: true, schema: { type: 'integer' } },
        { name: 'q', in: 'query', required: false, schema: { type: 'string', maxLength: 30 } },
      ],
      requestBody: {
        contentType: 'application/json',
        required: true,
        properties: [
          { name: 'comment', required: false, schema: { type: 'string' } },
          { name: 'priority', required: true, schema: { type: 'integer' } },
          { name: 'title', required: true, schema: { type: 'string', maxLength: 50 } },
        ],
      },
      tags: [],
    };

    const base = buildBaseJsonPayload(op.requestBody!);
    expect(base).toEqual({ priority: 1, title: 'sectest-probe' });

    const probes = generateInputProbes(op, defaultInputConfig);

    // Path integer gets type-confusion
    const pathType = probes.find((p) => p.location === 'path' && p.fieldName === 'noteId');
    expect(pathType?.kind).toBe('type-confusion');
    expect(pathType?.path).toBe('/v1/notes/not-a-number');

    // Query string gets raw %00 and maxLength + 1 = 31
    const qNul = probes.find((p) => p.location === 'query' && p.kind === 'nul-byte');
    expect(qNul?.rawQuery).toBe('q=probe%00test');
    const qLen = probes.find((p) => p.location === 'query' && p.kind === 'length-limit');
    expect(qLen?.probeLength).toBe(31);
    expect(qLen?.query?.q?.length).toBe(31);

    // Body comment (no maxLength) uses defaultMaxLength + 1 = 16385
    const commentLen = probes.find(
      (p) => p.location === 'body' && p.fieldName === 'comment' && p.kind === 'length-limit',
    );
    expect(commentLen?.probeLength).toBe(16385);
    const parsedCommentBody = JSON.parse(commentLen!.body!) as Record<string, unknown>;
    expect((parsedCommentBody.comment as string).length).toBe(16385);
    expect(parsedCommentBody.title).toBe('sectest-probe');

    // Body title (maxLength: 50) uses 51
    const titleLen = probes.find(
      (p) => p.location === 'body' && p.fieldName === 'title' && p.kind === 'length-limit',
    );
    expect(titleLen?.probeLength).toBe(51);

    // Body nul-byte produces valid JSON containing \u0000
    const commentNul = probes.find(
      (p) => p.location === 'body' && p.fieldName === 'comment' && p.kind === 'nul-byte',
    );
    expect(commentNul?.body).toContain('\\u0000');
  });

  it('strictly enforces maxProbesPerOperation cap deterministically on wide schemas', () => {
    const properties = Array.from({ length: 20 }, (_, i) => ({
      name: `field_${String(i).padStart(2, '0')}`,
      required: false,
      schema: { type: 'string' },
    }));

    const wideOp: SurfaceOperation = {
      method: 'POST',
      pathTemplate: '/v1/wide',
      resolvedPath: '/v1/wide',
      effectiveSecurity: [],
      effectiveAuth: { source: 'spec', schemes: [] },
      isDeclaredPublic: false,
      parameters: [],
      requestBody: {
        contentType: 'application/json',
        required: true,
        properties,
      },
      tags: [],
    };

    const run1 = generateInputProbes(wideOp, {
      ...defaultInputConfig,
      maxProbesPerOperation: 6,
    });
    const run2 = generateInputProbes(wideOp, {
      ...defaultInputConfig,
      maxProbesPerOperation: 6,
    });

    expect(run1).toHaveLength(6);
    expect(run1).toEqual(run2);
  });
});
