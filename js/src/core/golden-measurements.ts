import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import { Buffer } from 'buffer';
import * as v from 'valibot';
import { parse } from 'yaml';
import type { ComposeManagerAction } from '../types/compose-manager';
import type { AttestationVerificationResult } from '../types/inference-client';
import type { Awaitable } from '../types/shared';
import type {
  MeasuredDeployment,
  TdxBootMeasurements,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { sha256 } from '../utils/common';
import { VerificationError } from '../utils/errors';
// Keep the offline root aligned with sigstore-trust-root's production bundle.
import sigstoreTrustedRoot from './sigstore-trusted-root.json';

const schemaVersion = 1;
const productionCertificateIdentity =
  'https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main';
const issuer = 'https://token.actions.githubusercontent.com';
const aliases: Record<string, string> = {
  vcpus: 'cpu_count',
  memory_bytes: 'memory_size',
  qemu: 'qemu_version',
  gpus: 'num_gpus',
  nvswitches: 'num_nvswitches',
};
const windowFields = {
  valid_from: v.string(),
  revoked_at: v.optional(v.string()),
};
const shapeFields = {
  valid_from: v.optional(v.string()),
  vm_config: v.optional(
    v.record(v.string(), v.union([v.string(), v.number(), v.boolean()])),
  ),
};
const measurement = v.pipe(v.string(), v.regex(/^[0-9a-f]{96}$/));
const shape = v.union([
  v.strictObject({
    ...shapeFields,
    mrtd: measurement,
    rtmr0: measurement,
    rtmr1: measurement,
    rtmr2: measurement,
  }),
  v.strictObject({ ...shapeFields, measurement }),
]);
const snapshot = v.object({
  schema_version: v.literal(schemaVersion),
  published_at: v.pipe(
    v.string(),
    v.check((value) => Number.isFinite(Date.parse(value))),
  ),
  compose_files: v.record(
    v.string(),
    v.object({
      ...windowFields,
      commit: v.string(),
      repo: v.string(),
      path: v.string(),
    }),
  ),
  environment: v.literal('prod'),
  signing: v.object({
    certificate_identity: v.string(),
    oidc_issuer: v.literal(issuer),
  }),
  keys: v.object({
    app_ids: v.object({ cloud_api: v.string(), inference: v.string() }),
    accepted_mr_kms: v.array(v.string()),
  }),
  os_images: v.record(
    v.string(),
    v.object({ ...windowFields, kind: v.string(), shapes: v.array(shape) }),
  ),
  images: v.record(v.string(), v.record(v.string(), v.object(windowFields))),
  apps: v.nullish(
    v.record(
      v.string(),
      v.object({
        ...windowFields,
        kind: v.string(),
        platforms: v.array(v.string()),
        kms_root: v.string(),
      }),
    ),
  ),
  kms_roots: v.nullish(
    v.record(
      v.string(),
      v.object({ ...windowFields, accepted_mr_kms: v.array(v.string()) }),
    ),
  ),
});
function fail(reason: string): never {
  throw new VerificationError({
    code: 'policy.golden_measurements',
    details: { reason },
  });
}
// Track the earliest revocation while checking the reports and downloading files.
class GoldenDecision {
  readonly now = Date.now();
  private first?: { at: number; reason: string };

  check(
    entry: { valid_from: string; revoked_at?: string } | undefined,
    reason: string,
  ) {
    if (!entry || !(Date.parse(entry.valid_from) <= this.now)) fail(reason);
    if (entry.revoked_at === undefined) return;
    const at = Date.parse(entry.revoked_at);
    if (!(this.now < at)) fail(reason);
    if (!this.first || at < this.first.at) this.first = { at, reason };
  }

  finish() {
    if (this.first && Date.now() >= this.first.at) fail(this.first.reason);
  }
}

const jsonObject = v.pipe(
  v.string(),
  v.parseJson(),
  v.record(v.string(), v.unknown()),
);
function parseObject(text: unknown) {
  const parsed = v.safeParse(jsonObject, text);
  return parsed.success ? parsed.output : undefined;
}

type ImageRef = [name: string, digest: string];
type ManagedCompose = { text: string; images?: ImageRef[] };

function imageRefs(text: string, managed = false): ImageRef[] {
  const refs: ImageRef[] = [];
  for (const [, ref, digest] of text
    .toLowerCase()
    .matchAll(
      /(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b/g,
    )) {
    const name = ref
      .replace(/^(?:index\.|registry-1\.)?docker\.io\/(?:library\/)?/, '')
      .replace(/:[^/]*$/, '');
    refs.push([name, digest]);
  }
  // Signed files can contain shell patterns that only mention the digest prefix.
  const marker = managed ? /@sha256:[0-9a-f]{64}/i : /@sha256:/i;
  if (
    (!refs.length && !managed) ||
    refs.length !== text.split(marker).length - 1
  )
    fail('image');
  return refs;
}

function composeImages(text: string, managed = false) {
  const refs = imageRefs(managed ? stripComposeComments(text) : text, managed);
  let requiresManager = false;
  let compose: { services?: Record<string, unknown> };
  try {
    compose = parse(text, { merge: true, maxAliasCount: managed ? 512 : 100 });
  } catch {
    fail('image');
  }
  for (const service of Object.values(compose?.services ?? { main: compose })) {
    const { image, build, pull_policy } = (service ?? {}) as {
      image?: unknown;
      build?: unknown;
      pull_policy?: unknown;
    };
    if (image === undefined) continue;
    if (
      managed &&
      build != null &&
      pull_policy === 'build' &&
      typeof image === 'string' &&
      !image.includes('@')
    )
      continue;
    if (
      typeof image !== 'string' ||
      !/^(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?$/i.test(
        image,
      )
    )
      fail('image');
    const [ref] = imageRefs(image);
    refs.push(ref);
    if (
      ref[0] === 'nearaidev/compose-manager' ||
      ref[0] === 'nearaidev/compose-manager-launcher'
    )
      requiresManager = true;
  }
  return { refs, requiresManager };
}

function actionTime(timestamp: string) {
  const ms = Date.parse(timestamp);
  const fraction = timestamp.match(/\.(\d+)(?:Z|[+-]\d\d:\d\d)$/i)?.[1] ?? '';
  if (!Number.isFinite(ms) || fraction.length > 9) fail('invalid_evidence');
  return (
    BigInt(Math.floor(ms / 1000)) * 1_000_000_000n +
    BigInt(fraction.padEnd(9, '0'))
  );
}

type GoldenEvidence = Pick<AttestationVerificationResult, 'gateway' | 'models'>;

function requireModels(models: readonly VerifiedModelAttestation[]) {
  if (!Array.isArray(models) || models.length === 0)
    throw new VerificationError({ code: 'policy.model_attestation_required' });
}

/** Receives the verified Gateway and at least one verified NEAR model report. */
export type GoldenMeasurementsVerifier = (
  evidence: GoldenEvidence,
) => Awaitable<GoldenMeasurementsResult>;

export type VerifyGoldenMeasurementsParams = GoldenEvidence & {
  catalog?: GoldenMeasurementsCatalog;
  verifier?: GoldenMeasurementsVerifier;
};

export type CreateDefaultGoldenMeasurementsVerifierParams = {
  catalog?: GoldenMeasurementsCatalog;
  url?: string;
  certificateIdentity?: string;
  /** Lifetime of the online catalog. Deployments are matched on every call. */
  catalogCacheTimeToLiveMs?: number;
};

// Keep partial policy checks out of the public catalog API.
export const checkGoldenBoot = Symbol('checkGoldenBoot');
const matchGolden = Symbol('matchGolden');

/** A verified production snapshot shared by Gateway and model policies. */
export class GoldenMeasurementsCatalog {
  private constructor(
    private data: v.InferOutput<typeof snapshot>,
    readonly digest: string,
    private composeFiles: Map<string, ManagedCompose>,
  ) {}

  static async fromSigned(
    catalogJson: Uint8Array,
    signatureBundle: string,
    composeFiles: Uint8Array[] = [],
    certificateIdentity = productionCertificateIdentity,
  ): Promise<GoldenMeasurementsCatalog> {
    const catalogBytes = Uint8Array.from(catalogJson);
    try {
      const signature = JSON.parse(signatureBundle);
      if ('dsseEnvelope' in signature) fail('signature');
      const verifier = new SigstoreVerifier({ bundleVersions: ['0.3'] });
      await verifier.loadSigstoreRoot(sigstoreTrustedRoot);
      if (
        !(await verifier.verifyArtifact(
          certificateIdentity,
          issuer,
          signature,
          catalogBytes,
        ))
      )
        fail('signature');
    } catch {
      fail('signature');
    }
    let value: unknown;
    try {
      value = JSON.parse(
        new TextDecoder('utf-8', { fatal: true }).decode(catalogBytes),
      );
    } catch {
      fail('snapshot');
    }
    const header = v.safeParse(v.object({ schema_version: v.number() }), value);
    if (!header.success) fail('snapshot');
    const actual = header.output.schema_version;
    if (!Number.isSafeInteger(actual) || actual < 1) fail('snapshot');
    if (actual !== schemaVersion)
      throw new VerificationError({
        code: 'policy.golden_measurements',
        details: {
          reason: 'unsupported_schema_version',
          actual,
          supported: [schemaVersion],
        },
      });
    const parsed = v.safeParse(snapshot, value);
    if (
      !parsed.success ||
      parsed.output.signing.certificate_identity !== certificateIdentity ||
      (parsed.output.apps && !parsed.output.kms_roots)
    )
      fail('snapshot');
    return new GoldenMeasurementsCatalog(
      parsed.output,
      (await sha256(catalogBytes)).toString('hex'),
      new Map(await Promise.all(composeFiles.map(indexComposeFile))),
    );
  }

  [checkGoldenBoot](
    kind: 'cloud_api' | 'inference',
    boot: TdxBootMeasurements | undefined,
    deployment: MeasuredDeployment,
    vmConfig?: string,
    decision = new GoldenDecision(),
  ): void {
    const {
      osImageHash,
      appId,
      mrKms,
      snpLaunchMeasurement: snp,
    } = deployment.runtimeMeasurements;
    const { keys, apps, kms_roots: roots } = this.data;
    let accepted = keys.accepted_mr_kms;
    if (apps) {
      // An app counts only for its role, on its platforms and with its KMS root.
      const app =
        (appId && Object.hasOwn(apps, appId) ? apps[appId] : undefined) ??
        fail('keys');
      decision.check(app, 'keys');
      const root =
        (roots && Object.hasOwn(roots, app.kms_root)
          ? roots[app.kms_root]
          : undefined) ?? fail('keys');
      decision.check(root, 'keys');
      if (
        app.kind !== kind ||
        !app.platforms.includes(snp === undefined ? 'tdx' : 'snp')
      )
        fail('keys');
      accepted = root.accepted_mr_kms;
    } else if (!appId || appId !== keys.app_ids[kind]) {
      // Catalogs published before the app table list one app ID per role.
      fail('keys');
    }
    if (snp === undefined && (!mrKms || !accepted.includes(mrKms)))
      fail('keys');
    const vm = parseObject(vmConfig) ?? fail('shape');
    if (snp !== undefined) {
      if (kind !== 'inference' || boot !== undefined) fail('shape');
      const inputs = parseObject(vm.sev_snp_measurement);
      vm.vcpu_type = inputs?.vcpu_type;
      vm.guest_features = inputs?.guest_features;
    }
    const hash = snp === undefined ? osImageHash : vm.os_image_hash;
    const os = typeof hash === 'string' && this.data.os_images[hash];
    if (!os || os.kind !== kind) fail('os_image');
    decision.check(os, 'os_image');
    const registers =
      boot &&
      [boot.mrTd, boot.rtMr0, boot.rtMr1, boot.rtMr2].map((value) =>
        value.length === 48
          ? Buffer.from(value).toString('hex')
          : fail('shape'),
      );
    if (
      !os.shapes.some((s) => {
        if ('measurement' in s) {
          if (s.measurement !== snp) return false;
        } else if (
          !registers ||
          ![s.mrtd, s.rtmr0, s.rtmr1, s.rtmr2].every(
            (val, i) => val === registers[i],
          )
        )
          return false;
        const cfg = s.vm_config;
        return (
          cfg &&
          ['vcpus', 'memory_bytes', 'qemu', 'gpus'].every((k) =>
            Object.hasOwn(cfg, k),
          ) &&
          (s.valid_from === undefined ||
            Date.parse(s.valid_from) <= decision.now) &&
          Object.entries(cfg).every(
            ([key, value]) => vm[aliases[key] ?? key] === value,
          )
        );
      })
    )
      fail('shape');
    const text = parseObject(deployment.appCompose)?.docker_compose_file;
    if (typeof text !== 'string') fail('image');
    const { refs, requiresManager } = composeImages(text);
    this.checkImages(refs, decision);
    if (kind === 'inference' && requiresManager && !deployment.composeManager)
      fail('missing_manager');
  }

  private checkImages(refs: ImageRef[], decision: GoldenDecision) {
    for (const [name, digest] of refs)
      decision.check(this.data.images[name]?.[digest], 'image');
  }

  async [matchGolden](
    result: GoldenEvidence,
    loadCompose?: (
      digest: string,
      entry: ComposeFile,
    ) => Promise<ManagedCompose>,
  ) {
    const decision = new GoldenDecision();
    const check = async (
      report: VerifiedModelAttestation | VerifiedGatewayAttestation,
      role: 'cloud_api' | 'inference',
    ) => {
      this[checkGoldenBoot](
        role,
        report.bootMeasurements,
        report.deployment,
        report.report.vmConfig,
        decision,
      );
      const mrKms =
        report.deployment.runtimeMeasurements.snpLaunchMeasurement === undefined
          ? ('verified' as const)
          : ('unavailable' as const);
      const manager = report.deployment.composeManager;
      if (!manager) return { boot: 'verified' as const, mrKms };
      if (
        report.deployment.runtimeMeasurements.snpLaunchMeasurement !== undefined
      )
        fail('unsupported_snp_manager');
      const id = report.deployment.runtimeMeasurements.instanceId;
      if (
        !id ||
        !/^[0-9a-f]{40}$/i.test(id) ||
        id.toLowerCase() !==
          manager.runtimeMeasurements.instanceId?.toLowerCase()
      )
        fail('instance_binding');
      const current = new Map<string, ComposeManagerAction>();
      for (const a of manager.actions) {
        const when = actionTime(a.timestamp);
        if (a.action === 'compose_manager_started')
          this.checkImages(imageRefs(a.image ?? ''), decision);
        if (a.action === 'compose_up' || a.action === 'compose_down') {
          if (!a.file) fail('invalid_evidence');
          const last = current.get(a.file);
          if (!last || when >= actionTime(last.timestamp))
            current.set(a.file, a);
        }
      }
      const hashes: string[] = [];
      for (const [path, action] of current) {
        if (action.action !== 'compose_up') continue;
        const digest = action.file_sha256 ?? '';
        const entry = this.data.compose_files[digest];
        if (!entry || entry.path !== path) fail('compose_file');
        decision.check(entry, 'compose_file');
        let file = this.composeFiles.get(digest);
        if (file === undefined) {
          if (!loadCompose) fail('missing_compose_file');
          file = await loadCompose(digest, entry);
        }
        file.images ??= composeImages(file.text, true).refs;
        this.checkImages(file.images, decision);
        hashes.push(digest);
      }
      if (!hashes.length) fail('compose_file');
      return {
        boot: 'verified' as const,
        mrKms,
        composeManager: 'verified' as const,
        composeFiles: hashes.sort(),
      };
    };
    const gateway = await check(result.gateway, 'cloud_api');
    const models = [];
    for (const model of result.models)
      models.push(await check(model, 'inference'));
    decision.finish();
    return {
      schemaVersion: this.data.schema_version,
      digest: this.digest,
      publishedAt: this.data.published_at,
      gateway,
      models,
    };
  }
}

export type GoldenMeasurementsResult = Awaited<
  ReturnType<GoldenMeasurementsCatalog[typeof matchGolden]>
>;
export type GoldenMeasurementsReport = GoldenMeasurementsResult['gateway'];

const productionCatalogUrl =
  'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json';

async function download(url: string) {
  try {
    const r = await fetch(url, {
      credentials: 'omit',
      signal: AbortSignal.timeout(20000),
      cache: 'no-store',
    });
    if (r.ok) return new Uint8Array(await r.arrayBuffer());
  } catch {
    fail('unavailable');
  }
  fail('unavailable');
}
export async function indexComposeFile(bytes: Uint8Array) {
  const text = new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
  const digest = (await sha256(bytes)).toString('hex');
  return [digest, { text }] as const;
}

export function stripComposeComments(text: string) {
  return text.replace(/(?:^|[ \t\r\n])#[^\r\n]*/g, ' ');
}

type ComposeFile = { repo: string; commit: string; path: string };

export function composeFileUrl(entry: ComposeFile) {
  const repo =
    /^https:\/\/github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)$/.exec(
      entry.repo,
    )?.[1];
  if (
    !repo ||
    repo.split('/').some((part) => part === '.' || part === '..') ||
    !/^[a-f0-9]{40}$/.test(entry.commit) ||
    !/^[a-zA-Z0-9_./-]+$/.test(entry.path) ||
    entry.path.split('/').includes('..')
  )
    fail('compose_file');
  return `https://raw.githubusercontent.com/${repo}/${entry.commit}/${entry.path}`;
}

async function downloadComposeFile(digest: string, entry: ComposeFile) {
  const bytes = await download(composeFileUrl(entry));
  const [actual, file] = await indexComposeFile(bytes);
  if (actual !== digest) fail('compose_digest');
  return file;
}

export class DefaultGoldenMeasurementsVerifier {
  private source: URL | GoldenMeasurementsCatalog;
  private catalogTtl: number;
  private certificateIdentity?: string;
  private cachedCatalog?: GoldenMeasurementsCatalog;
  private catalogExpiresAt = 0;
  private pendingCatalog?: Promise<GoldenMeasurementsCatalog>;
  private composeFiles = new Map<string, Promise<ManagedCompose>>();

  constructor({
    catalog,
    url,
    certificateIdentity,
    catalogCacheTimeToLiveMs,
  }: CreateDefaultGoldenMeasurementsVerifierParams = {}) {
    this.catalogTtl = catalogCacheTimeToLiveMs ?? 3_600_000;
    if (catalog !== undefined) {
      if (
        url !== undefined ||
        certificateIdentity !== undefined ||
        catalogCacheTimeToLiveMs !== undefined
      )
        throw new TypeError(
          'Choose either a fixed Golden catalog or online options',
        );
      this.source = catalog;
      return;
    }
    if (!Number.isFinite(this.catalogTtl) || this.catalogTtl < 0)
      throw new TypeError('Invalid Golden cache lifetime');
    const address = url ?? productionCatalogUrl;
    const parsed = URL.parse(address);
    if (
      !parsed ||
      !/^https?:\/\/[^/\\\s]/i.test(address) ||
      parsed.username ||
      parsed.password
    )
      throw new TypeError('Invalid Golden catalog URL');
    parsed.hash = '';
    this.source = parsed;
    this.certificateIdentity = certificateIdentity;
  }
  private async load(catalogUrl: URL) {
    const bundleUrl = new URL(catalogUrl);
    bundleUrl.pathname += '.sigstore.json';
    const [catalogJson, signatureBundle] = await Promise.all([
      download(catalogUrl.href),
      download(bundleUrl.href),
    ]);
    return GoldenMeasurementsCatalog.fromSigned(
      catalogJson,
      new TextDecoder().decode(signatureBundle),
      [],
      this.certificateIdentity,
    );
  }
  async getCatalog(force: boolean) {
    if (this.source instanceof GoldenMeasurementsCatalog)
      return { catalog: this.source, cached: false };
    if (!force && this.cachedCatalog && Date.now() < this.catalogExpiresAt)
      return { catalog: this.cachedCatalog, cached: true };
    this.pendingCatalog ??= this.load(this.source)
      .then((g) => {
        if (this.catalogTtl) this.cachedCatalog = g;
        this.catalogExpiresAt = Date.now() + this.catalogTtl;
        return g;
      })
      .finally(() => {
        this.pendingCatalog = undefined;
      });
    return { catalog: await this.pendingCatalog, cached: false };
  }
  private loadCompose = (digest: string, entry: ComposeFile) => {
    let promise = this.composeFiles.get(digest);
    if (!promise) {
      promise = downloadComposeFile(digest, entry);
      this.composeFiles.set(digest, promise);
      void promise.catch(() => this.composeFiles.delete(digest));
    }
    return promise;
  };

  verifyAttestations(
    evidence: GoldenEvidence,
    catalog: GoldenMeasurementsCatalog,
  ) {
    return catalog[matchGolden](
      evidence,
      this.source instanceof URL ? this.loadCompose : undefined,
    );
  }

  async verify(evidence: GoldenEvidence) {
    requireModels(evidence.models);
    const { catalog, cached } = await this.getCatalog(false);
    try {
      return await this.verifyAttestations(evidence, catalog);
    } catch (err) {
      if (!cached || !shouldRefreshGolden(err)) throw err;
      return this.verifyAttestations(
        evidence,
        (await this.getCatalog(true)).catalog,
      );
    }
  }
}

function shouldRefreshGolden(err: unknown) {
  return (
    err instanceof VerificationError &&
    err.failure.code === 'policy.golden_measurements' &&
    !['unavailable', 'compose_digest', 'missing_compose_file'].includes(
      err.failure.details.reason,
    )
  );
}

// The client can prefetch the catalog alongside attestations for SDK-created verifiers.
const builtInVerifiers = new WeakMap<
  GoldenMeasurementsVerifier,
  DefaultGoldenMeasurementsVerifier
>();

/** Fetch independent inputs in parallel. Retry a mismatch once with refreshed cached inputs. */
export async function runGoldenPreflight<T>(
  verifier: GoldenMeasurementsVerifier,
  load: (
    force: boolean,
  ) => Promise<{ session: T; evidence: GoldenEvidence; cached: boolean }>,
  force: boolean,
) {
  const builtIn = builtInVerifiers.get(verifier);
  if (!builtIn) {
    const {
      session,
      evidence: { gateway, models },
    } = await load(force);
    const summary = await verifyGoldenMeasurements({
      ...structuredClone({ gateway, models }),
      verifier,
    });
    return { session, summary };
  }
  const [attestation, source] = await Promise.all([
    load(force),
    builtIn.getCatalog(force),
  ]);
  const match = async (
    { session, evidence }: typeof attestation,
    { catalog }: typeof source,
  ) => ({
    session,
    summary: await builtIn.verifyAttestations(evidence, catalog),
  });
  try {
    return await match(attestation, source);
  } catch (err) {
    if (!(attestation.cached || source.cached) || !shouldRefreshGolden(err))
      throw err;
  }
  const [freshAttestation, freshSource] = await Promise.all([
    attestation.cached ? load(true) : attestation,
    source.cached ? builtIn.getCatalog(true) : source,
  ]);
  return match(freshAttestation, freshSource);
}

/** Reuse a signed catalog and its Compose files across independent checks. */
export function createDefaultGoldenMeasurementsVerifier(
  options: CreateDefaultGoldenMeasurementsVerifierParams = {},
): GoldenMeasurementsVerifier {
  const verifier = new DefaultGoldenMeasurementsVerifier(options);
  const verify = verifier.verify.bind(verifier);
  builtInVerifiers.set(verify, verifier);
  return verify;
}

/** Check the verified Gateway and a nonempty set of verified model reports. */
export async function verifyGoldenMeasurements({
  gateway,
  models,
  catalog,
  verifier,
}: VerifyGoldenMeasurementsParams): Promise<GoldenMeasurementsResult> {
  requireModels(models);
  const evidence = { gateway, models };
  if (catalog !== undefined) {
    if (verifier !== undefined)
      throw new TypeError('Choose either a Golden catalog or a verifier');
    return catalog[matchGolden](evidence);
  }
  const verify = verifier ?? createDefaultGoldenMeasurementsVerifier();
  const result = await verify(evidence);
  if (!result) fail('invalid_result');
  return result;
}
