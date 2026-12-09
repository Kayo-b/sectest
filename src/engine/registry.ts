import {
  SectestError,
  type ActiveCheck,
  type CredentialProvider,
  type Layer,
  type PassiveInspector,
  type Reporter,
} from './types.js';

export class PluginRegistry {
  private readonly activeChecks = new Map<string, ActiveCheck>();
  private readonly passiveInspectors = new Map<string, PassiveInspector>();
  private readonly reporters = new Map<string, Reporter>();
  private readonly credentialProviders = new Map<string, CredentialProvider>();

  registerCheck(check: ActiveCheck): this {
    this.activeChecks.set(check.id, check);
    return this;
  }

  registerPassiveInspector(inspector: PassiveInspector): this {
    this.passiveInspectors.set(inspector.id, inspector);
    return this;
  }

  registerReporter(reporter: Reporter): this {
    this.reporters.set(reporter.format, reporter);
    return this;
  }

  registerCredentialProvider(provider: CredentialProvider): this {
    this.credentialProviders.set(provider.type, provider);
    return this;
  }

  getCredentialProviders(): Map<string, CredentialProvider> {
    return new Map(this.credentialProviders);
  }

  getActiveChecks(): ActiveCheck[] {
    return Array.from(this.activeChecks.values());
  }

  getPassiveInspectors(): PassiveInspector[] {
    return Array.from(this.passiveInspectors.values());
  }

  getReporter(format: string): Reporter {
    const reporter = this.reporters.get(format);
    if (!reporter) {
      const supported = Array.from(this.reporters.keys()).join(', ');
      throw new SectestError(
        `Unsupported report format "${format}". Supported formats: ${supported}`,
        'UNKNOWN_FORMAT',
        2,
      );
    }
    return reporter;
  }

  getAvailableLayers(): Set<Layer> {
    const layers = new Set<Layer>();
    for (const check of this.activeChecks.values()) {
      layers.add(check.layer);
    }
    for (const inspector of this.passiveInspectors.values()) {
      layers.add(inspector.layer);
    }
    return layers;
  }
}
