import fs from 'node:fs';

function readPackageVersion(): string {
  const pkgUrl = new URL('../package.json', import.meta.url);
  const raw = fs.readFileSync(pkgUrl, 'utf8');
  const parsed = JSON.parse(raw) as { version?: unknown };
  if (typeof parsed.version !== 'string' || parsed.version.trim().length === 0) {
    throw new Error('package.json is missing a valid version string');
  }
  return parsed.version.trim();
}

export const TOOL_VERSION: string = readPackageVersion();
