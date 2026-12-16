import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import { Buffer } from 'buffer';
import * as v from 'valibot';
import type { ComposeManagerAction } from '../types/compose-manager';
import type {
  AttestationVerificationResult,
  GoldenOptions,
} from '../types/inference-client';
import type {
  MeasuredDeployment,
  TdxQuoteVerificationResult,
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
    certificate_identity: v.literal(signer),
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

/** A verified production snapshot shared by Gateway and model policies. */
export class GoldenMeasurements {
  private constructor(
    private readonly data: v.InferOutput<typeof snapshot>,
    readonly digest: string,
    private readonly files: Readonly<Record<string, Uint8Array>>,
  ) {}
  static async fromSigned(
    document: Uint8Array,
    bundle: string,
    files: Readonly<Record<string, Uint8Array>> = {},
  ): Promise<GoldenMeasurements> {
    const raw = Uint8Array.from(document);
    try {
      const verifier = new SigstoreVerifier({ bundleVersions: ['0.3'] });
      await verifier.loadSigstoreRoot(trustedRoot);
      if (
        !(await verifier.verifyArtifact(
          signer,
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
      return new GoldenMeasurements(
        v.parse(
          snapshot,
          JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw)),
        ),
        (await sha256(raw)).toString('hex'),
        files,
      );
    } catch {
      fail('snapshot');
    }
  }

  check(
    kind: 'cloud_api' | 'inference',
    quote: TdxQuoteVerificationResult,
    deployment: MeasuredDeployment,
    vmConfig?: string,
  ): void {
    const now = Date.now();
    const { osImageHash, appId, mrKms } = deployment.runtimeMeasurements;
    if (
      !appId ||
      appId !== this.data.keys.app_ids[kind] ||
      !mrKms ||
      !this.data.keys.accepted_mr_kms.includes(mrKms)
    )
      fail('keys');
    const os = osImageHash && this.data.os_images[osImageHash];
    if (!os || os.kind !== kind || !active(os, now)) fail('os_image');
    const vm = object(vmConfig, 'shape');
    const registers = [quote.mrTd, quote.rtMr0, quote.rtMr1, quote.rtMr2].map(
      (value) =>
        value?.length === 48
          ? Buffer.from(value).toString('hex')
          : fail('shape'),
    );
    if (
      !os.shapes.some((s) => {
        if ('measurement' in s) return false;
        const cfg = s.vm_config;
        return (
          cfg &&
          ['vcpus', 'memory_bytes', 'qemu', 'gpus'].every((k) =>
            Object.hasOwn(cfg, k),
          ) &&
          (s.valid_from === undefined || Date.parse(s.valid_from) <= now) &&
          [s.mrtd, s.rtmr0, s.rtmr1, s.rtmr2].every(
            (val, i) => val === registers[i],
          ) &&
          Object.entries(cfg).every(
            ([key, value]) => vm[aliases[key] ?? key] === value,
          )
        );
      })
    )
      fail('shape');
    const text = object(deployment.appCompose, 'image').docker_compose_file;
    if (typeof text !== 'string') fail('image');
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
    const check = async (
      report: VerifiedModelAttestation | VerifiedGatewayAttestation,
      role: 'cloud_api' | 'inference',
    ) => {
      const quote = quotes.get(report.deployment);
      if (!quote) fail('invalid_evidence');
      this.check(role, quote, report.deployment, report.report.vmConfig);
      const manager = report.deployment.composeManager;
      if (!manager) {
        if (
          role === 'inference' &&
          report.deployment.appCompose
            .toLowerCase()
            .includes('nearaidev/compose-manager')
        )
          fail('missing_manager');
        return { boot: 'verified' as const };
      }
      const current = new Map<string, ComposeManagerAction>();
      for (const a of [...manager.actions].sort(
        (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
      )) {
        if (!Number.isFinite(Date.parse(a.timestamp))) fail('invalid_evidence');
        if (a.action === 'compose_manager_started')
          this.images(a.image ?? '', Date.now());
        if (a.action === 'compose_up' || a.action === 'compose_down') {
          if (!a.file) fail('invalid_evidence');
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
        let promise = fileCache.get(digest);
        if (!promise) {
          promise = composeFile(digest, entry, online ? undefined : this.files);
          fileCache.set(digest, promise);
          void promise.catch(() => fileCache.delete(digest));
        }
        this.images(await promise, Date.now(), true);
        hashes.push(digest);
      }
      if (!hashes.length) fail('compose_file');
      return {
        boot: 'verified' as const,
        composeManager: 'verified' as const,
        composeFiles: hashes.sort(),
      };
    };
    return {
      schemaVersion: 1 as const,
      digest: this.digest,
      publishedAt: this.data.published_at,
      gateway: await check(result.gateway, 'cloud_api'),
      models: await Promise.all(
        result.models.map((m) => check(m, 'inference')),
      ),
    };
  }
}

export type GoldenResult = Awaited<ReturnType<GoldenMeasurements['match']>>;
const quotes = new WeakMap<MeasuredDeployment, TdxQuoteVerificationResult>();
export function rememberQuote(
  deployment: MeasuredDeployment,
  quote: TdxQuoteVerificationResult,
) {
  quotes.set(deployment, quote);
}

const release =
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
export async function composeFile(
  digest: string,
  entry: { repo: string; commit: string; path: string },
  files?: Readonly<Record<string, Uint8Array>>,
) {
  if (
    !files &&
    (entry.repo !== 'https://github.com/nearai/cvm-compose-files' ||
      !/^[a-f0-9]{40}$/.test(entry.commit) ||
      !/^[-a-zA-Z0-9_./]+$/.test(entry.path) ||
      entry.path.split('/').includes('..'))
  )
    fail('compose_file');
  const raw = files
    ? files[digest]
    : await download(
        `https://raw.githubusercontent.com/nearai/cvm-compose-files/${entry.commit}/${entry.path}`,
      );
  if (!raw) fail('missing_compose_file');
  const bytes = Uint8Array.from(raw);
  if ((await sha256(bytes)).toString('hex') !== digest) fail('compose_digest');
  return new TextDecoder('utf-8', { ignoreBOM: true })
    .decode(bytes)
    .replace(/(?:^|[ \t\r\n])#[^\r\n]*/g, ' ');
}
export class GoldenCache {
  private cached?: GoldenMeasurements;
  private expires = 0;
  private pending?: Promise<GoldenMeasurements>;
  private files = new Map<string, Promise<string>>();
  constructor(
    private source: Exclude<
      GoldenOptions['goldenMeasurements'],
      false | undefined
    >,
    private ttl: number,
  ) {
    if (!Number.isFinite(ttl) || ttl < 0)
      throw new TypeError('Invalid Golden cache lifetime');
  }
  private async load() {
    if (this.source instanceof GoldenMeasurements) return this.source;
    if (this.source !== true)
      return GoldenMeasurements.fromSigned(
        this.source.document,
        this.source.bundle,
        this.source.composeFiles,
      );
    const [doc, bundle] = await Promise.all([
      download(release),
      download(`${release}.sigstore.json`),
    ]);
    return GoldenMeasurements.fromSigned(doc, new TextDecoder().decode(bundle));
  }
  async get(force: boolean) {
    if (this.cached && this.source !== true)
      return { catalog: this.cached, cached: false };
    if (!force && this.cached && Date.now() < this.expires)
      return { catalog: this.cached, cached: true };
    this.pending ??= this.load()
      .then((g) => {
        if (this.ttl || this.source !== true) this.cached = g;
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
    forceGolden: boolean,
  ) {
    const [a, g] = await Promise.all([load(force), this.get(forceGolden)]);
    const match = async (session: T, catalog: GoldenMeasurements) => ({
      session,
      summary: await catalog.match(
        session.attestationResult as AttestationVerificationResult,
        this.files,
        this.source === true,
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
