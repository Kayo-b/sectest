import { SectestError, type Finding } from '../../engine/types.js';
import { computeFingerprint } from '../../policy/fingerprint.js';
import { inspectBrowserSnapshot } from './inspectors.js';
import type {
  BrowserCaptureRequest,
  BrowserCookie,
  BrowserDriver,
  BrowserPageSnapshot,
  PlaywrightPageLike,
  WebStorageEntry,
} from './types.js';

export interface InspectPlaywrightPageOptions {
  responseHeaders?: Record<string, string>;
  routePath?: string;
  sessionCookiePatterns?: string[];
}

interface StorageDump {
  localStorage: WebStorageEntry[];
  sessionStorage: WebStorageEntry[];
}

function readWebStorageInPage(): StorageDump {
  const dump = (storage: { length: number; key(i: number): string | null; getItem(k: string): string | null }): WebStorageEntry[] => {
    const entries: WebStorageEntry[] = [];
    for (let i = 0; i < storage.length; i += 1) {
      const key = storage.key(i);
      if (key !== null) {
        entries.push({ key, value: storage.getItem(key) ?? '' });
      }
    }
    return entries;
  };
  const g = globalThis as unknown as {
    localStorage?: { length: number; key(i: number): string | null; getItem(k: string): string | null };
    sessionStorage?: { length: number; key(i: number): string | null; getItem(k: string): string | null };
  };
  return {
    localStorage: g.localStorage ? dump(g.localStorage) : [],
    sessionStorage: g.sessionStorage ? dump(g.sessionStorage) : [],
  };
}

export async function inspectPlaywrightPage(
  page: PlaywrightPageLike,
  options: InspectPlaywrightPageOptions = {},
): Promise<Finding[]> {
  const url = page.url();
  let routePath = options.routePath;
  if (!routePath) {
    try {
      routePath = new URL(url).pathname || '/';
    } catch {
      routePath = '/';
    }
  }

  const cookies = await page.context().cookies([url]);
  const storage = await page.evaluate(readWebStorageInPage);

  const snapshot: BrowserPageSnapshot = {
    url,
    routePath,
    responseHeaders: options.responseHeaders ?? {},
    cookies,
    localStorage: storage.localStorage,
    sessionStorage: storage.sessionStorage,
  };

  const rawFindings = inspectBrowserSnapshot(snapshot, {
    sessionCookiePatterns: options.sessionCookiePatterns,
  });

  return rawFindings.map((raw) => ({
    ...raw,
    status: 'active',
    fingerprint: computeFingerprint(
      raw.ruleId,
      raw.operation.method,
      raw.operation.path,
      raw.subjectKey,
    ),
  }));
}

interface PlaywrightModuleLike {
  chromium: {
    launch(options: { headless: boolean }): Promise<{
      newContext(options: {
        ignoreHTTPSErrors: boolean;
        storageState?: string;
      }): Promise<{
        newPage(): Promise<
          PlaywrightPageLike & {
            goto(
              url: string,
              options: { waitUntil: string; timeout: number },
            ): Promise<{ headers(): Record<string, string> } | null>;
            close(): Promise<void>;
          }
        >;
        cookies(urls?: string | string[]): Promise<BrowserCookie[]>;
        close(): Promise<void>;
      }>;
      close(): Promise<void>;
    }>;
  };
}

export type DynamicModuleLoader = (specifier: string) => Promise<unknown>;

export function createPlaywrightBrowserDriver(
  loadModule: DynamicModuleLoader = (id) => import(id),
): BrowserDriver {
  return {
    async capture(request: BrowserCaptureRequest): Promise<BrowserPageSnapshot[]> {
      let pw: PlaywrightModuleLike;
      try {
        pw = (await loadModule('playwright')) as PlaywrightModuleLike;
      } catch {
        throw new SectestError(
          'Optional dependency "playwright" is not installed. Install it with "npm install -D playwright && npx playwright install chromium" to run --layers browser via CLI.',
          'BROWSER_DRIVER_MISSING',
          2,
        );
      }

      const browser = await pw.chromium.launch({ headless: true });
      try {
        const context = await browser.newContext({
          ignoreHTTPSErrors: false,
          ...(request.storageStatePath ? { storageState: request.storageStatePath } : {}),
        });
        try {
          const snapshots: BrowserPageSnapshot[] = [];
          const normalizedBase = request.baseUrl.replace(/\/+$/, '');

          for (const routePath of request.routes) {
            const page = await context.newPage();
            try {
              const targetUrl = `${normalizedBase}${routePath}`;
              const response = await page.goto(targetUrl, {
                waitUntil: 'domcontentloaded',
                timeout: request.timeoutMs,
              });
              const responseHeaders = response ? response.headers() : {};
              const cookies = await context.cookies([targetUrl]);
              const storage = await page.evaluate(readWebStorageInPage);

              snapshots.push({
                url: page.url() || targetUrl,
                routePath,
                responseHeaders,
                cookies,
                localStorage: storage.localStorage,
                sessionStorage: storage.sessionStorage,
              });
            } finally {
              await page.close();
            }
          }

          return snapshots;
        } finally {
          await context.close();
        }
      } finally {
        await browser.close();
      }
    },
  };
}
