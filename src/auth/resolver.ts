import type { PersonaConfig } from '../config/schema.js';
import {
  SectestError,
  type CredentialProvider,
  type CredentialResolverInterface,
  type ResolvedCredentials,
} from '../engine/types.js';
import { resolveBuiltInPersona } from './providers.js';

export interface CredentialResolverOptions {
  personas: Record<string, PersonaConfig>;
  customProviders?: Map<string, CredentialProvider>;
  env?: Record<string, string | undefined>;
  timeoutMs?: number;
}

export class CredentialResolver implements CredentialResolverInterface {
  private readonly personas: Record<string, PersonaConfig>;
  private readonly customProviders: Map<string, CredentialProvider>;
  private readonly env: Record<string, string | undefined>;
  private readonly timeoutMs: number;
  private readonly cache = new Map<string, Promise<ResolvedCredentials>>();

  constructor(options: CredentialResolverOptions) {
    this.personas = options.personas;
    this.customProviders = options.customProviders ?? new Map();
    this.env = options.env ?? process.env;
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  resolve(personaName: string): Promise<ResolvedCredentials> {
    const cached = this.cache.get(personaName);
    if (cached) {
      return cached;
    }

    const config = this.personas[personaName];
    if (!config) {
      return Promise.reject(
        new SectestError(
          `Unknown persona "${personaName}" (not declared in sectest.yaml personas)`,
          'CREDENTIAL_UNKNOWN_PERSONA',
          2,
        ),
      );
    }

    const promise = this.resolveFresh(personaName, config);
    this.cache.set(personaName, promise);
    return promise;
  }

  private async resolveFresh(
    personaName: string,
    config: PersonaConfig,
  ): Promise<ResolvedCredentials> {
    if (config.type === 'custom') {
      const provider = this.customProviders.get(config.provider);
      if (!provider) {
        const registered = Array.from(this.customProviders.keys()).join(', ') || '(none)';
        throw new SectestError(
          `Persona "${personaName}" references unregistered custom credential provider "${config.provider}". Registered custom providers: ${registered}`,
          'UNKNOWN_CREDENTIAL_PROVIDER',
          2,
        );
      }
      return provider.resolve(personaName, config.config, this.env);
    }

    return resolveBuiltInPersona(personaName, config, this.env, this.timeoutMs);
  }
}
