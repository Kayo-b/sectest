import fs from 'node:fs/promises';
import path from 'node:path';
import { SectestError } from '../engine/types.js';
import { ENV_EXAMPLE_TEMPLATE, SECTEST_YAML_TEMPLATE } from './templates/index.js';

export interface InitScaffoldOptions {
  cwd: string;
  force?: boolean;
}

export interface InitScaffoldResult {
  createdFiles: string[];
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

export async function scaffoldContractFiles(
  options: InitScaffoldOptions,
): Promise<InitScaffoldResult> {
  const targetDir = path.resolve(options.cwd);
  const files: Array<{ name: string; fullPath: string; content: string }> = [
    {
      name: 'sectest.yaml',
      fullPath: path.join(targetDir, 'sectest.yaml'),
      content: SECTEST_YAML_TEMPLATE,
    },
    {
      name: '.env.example',
      fullPath: path.join(targetDir, '.env.example'),
      content: ENV_EXAMPLE_TEMPLATE,
    },
  ];

  if (!options.force) {
    const existing: string[] = [];
    for (const f of files) {
      if (await fileExists(f.fullPath)) {
        existing.push(f.name);
      }
    }
    if (existing.length > 0) {
      throw new SectestError(
        `Refusing to overwrite existing file(s): ${existing.join(', ')}. Re-run with --force to overwrite.`,
        'INIT_FILE_EXISTS',
        2,
      );
    }
  }

  await fs.mkdir(targetDir, { recursive: true });
  for (const f of files) {
    await fs.writeFile(f.fullPath, f.content, 'utf8');
  }

  return {
    createdFiles: files.map((f) => f.fullPath),
  };
}
