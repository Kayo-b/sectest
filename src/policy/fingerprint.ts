import crypto from 'node:crypto';
import type { HttpMethod } from '../surface/types.js';

function normalizePath(pathTemplate: string): string {
  if (pathTemplate === '/') return '/';
  return pathTemplate.replace(/\/+$/, '');
}

export function computeFingerprint(
  ruleId: string,
  method: HttpMethod,
  pathTemplate: string,
  subjectKey?: string,
): string {
  const base = `${ruleId}|${method.toUpperCase()}|${normalizePath(pathTemplate)}`;
  const canonical = subjectKey ? `${base}|${subjectKey}` : base;
  return crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
}
