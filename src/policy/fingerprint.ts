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
): string {
  const canonical = `${ruleId}|${method.toUpperCase()}|${normalizePath(pathTemplate)}`;
  return crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
}
