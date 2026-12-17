import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import { Buffer } from 'buffer';
import * as v from 'valibot';
import { parse } from 'yaml';
import type { ComposeManagerAction } from '../types/compose-manager';
import type {
  AttestationVerificationResult,
  GoldenMeasurementsOptions,
} from '../types/inference-client';
import type {
  MeasuredDeployment,
  TdxBootMeasurements,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { sha256 } from '../utils/common';
import { VerificationError } from '../utils/errors';
// Keep the offline root aligned with sigstore-trust-root's production bundle.
import trustedRoot from './golden-trusted-root.json';

const signer =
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
  schema_version: v.literal(1),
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
});
function fail(reason: string): never {
  throw new VerificationError({
    code: 'policy.golden_measurements',
    details: { reason },
  });
}
function active(
  entry: { valid_from: string; revoked_at?: string } | undefined,
  now: number,
) {
  return (
    entry !== undefined &&
    Date.parse(entry.valid_from) <= now &&
    (entry.revoked_at === undefined || now < Date.parse(entry.revoked_at))
  );
}
function object(text: string | undefined, reason: string) {
  if (!text) fail(reason);
  try {
    return v.parse(v.record(v.string(), v.unknown()), JSON.parse(text));
  } catch {
    fail(reason);
  }
}

function checkBootImages(text: string, check: (image: string) => void) {
  let compose: { services?: Record<string, unknown> };
  try {
    compose = parse(text, { merge: true, maxAliasCount: 100 });
  } catch {
    fail('image');
  }
  for (const service of Object.values(compose?.services ?? { main: compose })) {
    const image = (service as { image?: unknown } | null)?.image;
    if (image === undefined) continue;
    if (
      typeof image !== 'string' ||
      !/^(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?$/i.test(
        image,
      )
    )
      fail('image');
    check(image);
  }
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

/** A verified production snapshot shared by Gateway and model policies. */
export class GoldenCatalog {
  private constructor(
    private data: v.InferOutput<typeof snapshot>,
    readonly digest: string,
    private files: Map<string, string>,
  ) {}
  static async fromSigned(
    document: Uint8Array,
    bundle: string,
    composeFiles: Uint8Array[] = [],
    certificateIdentity = signer,
  ): Promise<GoldenCatalog> {
    const raw = Uint8Array.from(document);
    try {
      const verifier = new SigstoreVerifier({ bundleVersions: ['0.3'] });
      await verifier.loadSigstoreRoot(trustedRoot);
      if (
        !(await verifier.verifyArtifact(
          certificateIdentity,
          issuer,
          JSON.parse(bundle),
          raw,
        ))
      )
        fail('signature');
    } catch {
      fail('signature');
    }
    try {
      const data = v.parse(
        snapshot,
        JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)),
      );
      if (data.signing.certificate_identity !== certificateIdentity)
        fail('snapshot');
      return new GoldenCatalog(
        data,
        (await sha256(raw)).toString('hex'),
        new Map(await Promise.all(composeFiles.map(indexComposeFile))),
      );
    } catch {
      fail('snapshot');
    }
  }

  check(
    kind: 'cloud_api' | 'inference',
    boot: TdxBootMeasurements | undefined,
    deployment: MeasuredDeployment,
    vmConfig?: string,
  ): void {
    const now = Date.now();
    const {
      osImageHash,
      appId,
      mrKms,
      snpLaunchMeasurement: snp,
    } = deployment.runtimeMeasurements;
    if (
      !appId ||
      appId !== this.data.keys.app_ids[kind] ||
      (snp === undefined &&
        (!mrKms || !this.data.keys.accepted_mr_kms.includes(mrKms)))
    )
      fail('keys');
    const vm = object(vmConfig, 'shape');
    if (snp !== undefined && (kind !== 'inference' || boot !== undefined))
      fail('shape');
    const hash = snp === undefined ? osImageHash : vm.os_image_hash;
    const os = typeof hash === 'string' && this.data.os_images[hash];
    if (!os || os.kind !== kind || !active(os, now)) fail('os_image');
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
          (s.valid_from === undefined || Date.parse(s.valid_from) <= now) &&
          Object.entries(cfg).every(
            ([key, value]) => vm[aliases[key] ?? key] === value,
          )
        );
      })
    )
      fail('shape');
    const text = object(deployment.appCompose, 'image').docker_compose_file;
    if (typeof text !== 'string') fail('image');
    checkBootImages(text, (image) => this.images(image, now));
    this.images(text, now);
  }
  private images(text: string, now: number, allowEmpty = false) {
    const refs = text
      .toLowerCase()
      .matchAll(
        /(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b/g,
      );
    let count = 0;
    for (const [, ref, digest] of refs) {
      const name = ref
        .replace(/^(?:index\.|registry-1\.)?docker\.io\/(?:library\/)?/, '')
        .replace(/:[^/]*$/, '');
      if (!active(this.data.images[name]?.[digest], now)) fail('image');
      count++;
    }
    if ((!count && !allowEmpty) || count !== text.split(/@sha256:/i).length - 1)
      fail('image');
  }
  async match(
    result: AttestationVerificationResult,
    fileCache: Map<string, Promise<string>>,
    online: boolean,
  ) {
    const images: [string, boolean][] = [];
    const files: { valid_from: string; revoked_at?: string }[] = [];
    const check = async (
      report: VerifiedModelAttestation | VerifiedGatewayAttestation,
      role: 'cloud_api' | 'inference',
    ) => {
      const mrKms =
        report.deployment.runtimeMeasurements.snpLaunchMeasurement === undefined
          ? ('verified' as const)
          : ('unavailable' as const);
      const manager = report.deployment.composeManager;
      if (!manager) {
        if (
          role === 'inference' &&
          report.deployment.appCompose
            .toLowerCase()
            .includes('nearaidev/compose-manager')
        )
          fail('missing_manager');
        return { boot: 'verified' as const, mrKms };
      }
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
          images.push([a.image ?? '', false]);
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
        if (!entry || entry.path !== path || !active(entry, Date.now()))
          fail('compose_file');
        let text = this.files.get(digest);
        if (text === undefined) {
          if (!online) fail('missing_compose_file');
          let promise = fileCache.get(digest);
          if (!promise) {
            promise = downloadComposeFile(digest, entry);
            fileCache.set(digest, promise);
            void promise.catch(() => fileCache.delete(digest));
          }
          text = await promise;
        }
        files.push(entry);
        images.push([text, true]);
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
    const models = await Promise.all(
      result.models.map((m) => check(m, 'inference')),
    );
    // Evaluate the entire deployment after the last download.
    const now = Date.now();
    for (const entry of files) if (!active(entry, now)) fail('compose_file');
    for (const [text, allowEmpty] of images) this.images(text, now, allowEmpty);
    const boot = (
      r: VerifiedModelAttestation | VerifiedGatewayAttestation,
      role: 'cloud_api' | 'inference',
    ) => this.check(role, r.bootMeasurements, r.deployment, r.report.vmConfig);
    boot(result.gateway, 'cloud_api');
    for (const model of result.models) boot(model, 'inference');
    return {
      schemaVersion: 1 as const,
      digest: this.digest,
      publishedAt: this.data.published_at,
      gateway,
      models,
    };
  }
}

export type GoldenMeasurementsResult = Awaited<
  ReturnType<GoldenCatalog['match']>
>;
export type GoldenMeasurementsReport = GoldenMeasurementsResult['gateway'];

const productionCatalogUrl =
  'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json';
async function latestProductionTag(): Promise<string> {
  try {
    const response = await fetch(
      'https://github.com/nearai/golden-measurements/releases/latest',
      {
        method: 'HEAD',
        redirect: 'manual',
        credentials: 'omit',
        cache: 'no-store',
        signal: AbortSignal.timeout(20000),
      },
    );
    const location = response.headers.get('location') ?? '';
    const match =
      /^https:\/\/github\.com\/nearai\/golden-measurements\/releases\/tag\/(prod-\d{4}-\d{2}-\d{2}(?:\.\d+)?)$/.exec(
        location,
      );
    if ([301, 302, 303, 307, 308].includes(response.status) && match)
      return match[1];
  } catch {
    fail('unavailable');
  }
  fail('unavailable');
}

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
  return [digest, text.replace(/(?:^|[ \t\r\n])#[^\r\n]*/g, ' ')] as const;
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
  const [actual, text] = await indexComposeFile(bytes);
  if (actual !== digest) fail('compose_digest');
  return text;
}

type GoldenSource = Exclude<
  GoldenMeasurementsOptions['goldenMeasurements'],
  false | undefined
>;

export class GoldenCache {
  private source: URL | Exclude<GoldenSource, true | string>;
  private cached?: GoldenCatalog;
  private expires = 0;
  private pending?: Promise<GoldenCatalog>;
  private files = new Map<string, Promise<string>>();
  constructor(
    source: GoldenSource,
    private ttl: number,
    private certificateIdentity?: string,
  ) {
    if (source instanceof GoldenCatalog && certificateIdentity !== undefined)
      throw new TypeError(
        'Set the certificate identity when constructing the Golden catalog',
      );
    if (!Number.isFinite(ttl) || ttl < 0)
      throw new TypeError('Invalid Golden cache lifetime');
    if (source === true || typeof source === 'string') {
      const address = source === true ? productionCatalogUrl : source;
      const url = URL.parse(address);
      if (
        !url ||
        !/^https?:\/\/[^/\\\s]/i.test(address) ||
        url.username ||
        url.password
      )
        throw new TypeError('Invalid Golden catalog URL');
      url.hash = '';
      this.source = url;
    } else {
      this.source = source;
    }
  }
  private async load() {
    if (this.source instanceof GoldenCatalog) return this.source;
    if (!(this.source instanceof URL))
      return GoldenCatalog.fromSigned(
        this.source.document,
        this.source.bundle,
        this.source.composeFiles,
        this.certificateIdentity,
      );
    const documentUrl = new URL(this.source);
    if (documentUrl.href === productionCatalogUrl) {
      if (typeof window !== 'undefined' || typeof self !== 'undefined')
        fail('browser_requires_fixed_catalog');
      const tag = await latestProductionTag();
      documentUrl.pathname = documentUrl.pathname.replace(
        '/latest/download/',
        '/download/' + tag + '/',
      );
    }
    const bundleUrl = new URL(documentUrl);
    bundleUrl.pathname += '.sigstore.json';
    const [doc, bundle] = await Promise.all([
      download(documentUrl.href),
      download(bundleUrl.href),
    ]);
    return GoldenCatalog.fromSigned(
      doc,
      new TextDecoder().decode(bundle),
      [],
      this.certificateIdentity,
    );
  }
  private get online() {
    return this.source instanceof URL;
  }
  async get(force: boolean) {
    if (this.cached && !this.online)
      return { catalog: this.cached, cached: false };
    if (!force && this.cached && Date.now() < this.expires)
      return { catalog: this.cached, cached: true };
    this.pending ??= this.load()
      .then((g) => {
        if (this.ttl || !this.online) this.cached = g;
        this.expires = Date.now() + this.ttl;
        return g;
      })
      .finally(() => {
        this.pending = undefined;
      });
    return { catalog: await this.pending, cached: false };
  }
  async preflight<T extends { attestationResult: unknown }>(
    load: (force: boolean) => Promise<{ session: T; cached: boolean }>,
    force: boolean,
  ) {
    const [a, g] = await Promise.all([load(force), this.get(force)]);
    const match = async (session: T, catalog: GoldenCatalog) => ({
      session,
      summary: await catalog.match(
        session.attestationResult as AttestationVerificationResult,
        this.files,
        this.online,
      ),
    });
    try {
      return await match(a.session, g.catalog);
    } catch (err) {
      if (
        !(a.cached || g.cached) ||
        !(err instanceof VerificationError) ||
        err.failure.code !== 'policy.golden_measurements' ||
        ['unavailable', 'compose_digest', 'missing_compose_file'].includes(
          err.failure.details.reason,
        )
      )
        throw err;
    }
    const [nextA, nextG] = await Promise.all([
      a.cached ? load(true) : a,
      g.cached ? this.get(true) : g,
    ]);
    return match(nextA.session, nextG.catalog);
  }
}
