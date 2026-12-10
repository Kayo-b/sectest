export interface BrowserCookie {
  name: string;
  value?: string;
  domain?: string;
  path?: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite?: 'Strict' | 'Lax' | 'None' | string;
}

export interface WebStorageEntry {
  key: string;
  value: string;
}

export interface BrowserPageSnapshot {
  url: string;
  routePath: string;
  responseHeaders: Record<string, string>;
  cookies: BrowserCookie[];
  localStorage: WebStorageEntry[];
  sessionStorage: WebStorageEntry[];
}

export interface BrowserInspectOptions {
  sessionCookiePatterns?: string[];
}

/**
 * Minimal structural subset of Playwright's `Page` interface so callers can pass
 * any Playwright `Page` without requiring `playwright` at build time.
 */
export interface PlaywrightPageLike {
  url(): string;
  evaluate<T>(pageFunction: () => T): Promise<T>;
  context(): {
    cookies(urls?: string | string[]): Promise<BrowserCookie[]>;
  };
}

export interface BrowserCaptureRequest {
  baseUrl: string;
  routes: string[];
  storageStatePath?: string;
  timeoutMs: number;
}

export interface BrowserDriver {
  capture(request: BrowserCaptureRequest): Promise<BrowserPageSnapshot[]>;
}
