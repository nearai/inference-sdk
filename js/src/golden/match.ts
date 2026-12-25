import { Buffer } from 'buffer';
import * as v from 'valibot';
import type { ComposeManagerAction } from '../types/compose-manager';
import type {
  MeasuredDeployment,
  TdxBootMeasurements,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import {
  activeComposeFiles,
  type ComposeFile,
  composeImages,
  imageRefs,
  type ImageRef,
  indexComposeFile,
  type LoadCompose,
  type ManagedCompose,
} from './compose';
import { fail, type GoldenEvidence, isMapping } from './policy';
import { type Snapshot, verifySignedCatalog } from './signed-catalog';

type DeploymentKind = 'cloud_api' | 'inference';
type BootShape = Snapshot['os_images'][string]['shapes'][number];

const aliases: Record<string, string> = {
  vcpus: 'cpu_count',
  memory_bytes: 'memory_size',
  qemu: 'qemu_version',
  gpus: 'num_gpus',
  nvswitches: 'num_nvswitches',
};

type ValidityWindow = {
  valid_from: string;
  revoked_at?: string;
};

// Track the earliest revocation while checking the reports and downloading files.
class GoldenDecision {
  readonly now = Date.now();
  #first?: { at: number; reason: string };

  check(entry: ValidityWindow | undefined, reason: string) {
    if (!entry || !(Date.parse(entry.valid_from) <= this.now)) fail(reason);
    if (entry.revoked_at === undefined) return;
    const at = Date.parse(entry.revoked_at);
    if (!(this.now < at)) fail(reason);
    if (!this.#first || at < this.#first.at) this.#first = { at, reason };
  }

  finish() {
    if (this.#first && Date.now() >= this.#first.at) fail(this.#first.reason);
  }
}

const jsonObject = v.pipe(
  v.string(),
  v.parseJson(),
  v.custom<Record<string, unknown>>(isMapping),
);
function parseObject(text: unknown) {
  const parsed = v.safeParse(jsonObject, text);
  return parsed.success ? parsed.output : undefined;
}

function bootVmConfig(
  text: string | undefined,
  kind: DeploymentKind,
  snp: string | undefined,
  boot: TdxBootMeasurements | undefined,
) {
  const vm = parseObject(text) ?? fail('shape');
  if (snp === undefined) return vm;
  if (kind !== 'inference' || boot !== undefined || !/^[0-9a-f]{96}$/.test(snp))
    fail('shape');

  // SNP constraints come from the nested measurement even if top-level fields exist.
  const inputs = parseObject(vm.sev_snp_measurement);
  vm.vcpu_type = inputs?.vcpu_type;
  vm.guest_features = inputs?.guest_features;
  return vm;
}

function tdxRegisters(boot: TdxBootMeasurements) {
  return [boot.mrTd, boot.rtMr0, boot.rtMr1, boot.rtMr2].map((value) =>
    value.length === 48 ? Buffer.from(value).toString('hex') : fail('shape'),
  );
}

type BootShapeInput = {
  snp?: string;
  registers?: string[];
  vm: Record<string, unknown>;
  now: number;
};

function matchesShape(shape: BootShape, input: BootShapeInput) {
  const { snp, registers, vm, now } = input;
  const matches =
    shape.platform === 'snp'
      ? shape.measurement === snp
      : registers &&
        shape.registers.every((value, i) => value === registers[i]);
  if (!matches) return false;

  const { vm_config: config, valid_from } = shape;
  if (!config) return false;
  const required = ['vcpus', 'memory_bytes', 'qemu', 'gpus'];
  if (!required.every((key) => Object.hasOwn(config, key))) return false;
  if (valid_from !== undefined && !(Date.parse(valid_from) <= now))
    return false;
  return Object.entries(config).every(([key, value]) => {
    const field = Object.hasOwn(aliases, key) ? aliases[key] : key;
    return Object.hasOwn(vm, field) && vm[field] === value;
  });
}

export type GoldenMeasurementsReport = {
  boot: 'verified';
  mrKms: 'verified' | 'unavailable';
} & (
  | { composeManager?: undefined; composeFiles?: undefined }
  | { composeManager: 'verified'; composeFiles: string[] }
);

export type GoldenMeasurementsResult = {
  schemaVersion: 1;
  digest: string;
  publishedAt: string;
  gateway: GoldenMeasurementsReport;
  models: GoldenMeasurementsReport[];
};

/** Original signed bytes and Compose files for an independent offline check. */
export type GoldenMeasurementsMaterials = {
  catalogJson: Uint8Array;
  signatureBundle: string;
  composeFiles: Uint8Array[];
};

/** A verified production snapshot shared by Gateway and model policies. */
export class GoldenMeasurementsCatalog {
  #data: Snapshot;
  #catalogJson: Uint8Array;
  #signatureBundle: string;
  #composeFiles: Map<string, ManagedCompose>;

  private constructor(
    data: Snapshot,
    readonly digest: string,
    catalogJson: Uint8Array,
    signatureBundle: string,
    composeFiles: Map<string, ManagedCompose>,
  ) {
    this.#data = data;
    this.#catalogJson = catalogJson;
    this.#signatureBundle = signatureBundle;
    this.#composeFiles = composeFiles;
  }

  static async fromSigned(
    catalogJson: Uint8Array,
    signatureBundle: string,
    composeFiles: Uint8Array[] = [],
    certificateIdentity?: string,
  ): Promise<GoldenMeasurementsCatalog> {
    const { data, digest, catalogBytes } = await verifySignedCatalog(
      catalogJson,
      signatureBundle,
      certificateIdentity,
    );
    return new GoldenMeasurementsCatalog(
      data,
      digest,
      catalogBytes,
      signatureBundle,
      new Map(await Promise.all(composeFiles.map(indexComposeFile))),
    );
  }

  /** Save the original inputs for GoldenMeasurementsCatalog.fromSigned. */
  exportMaterials(): GoldenMeasurementsMaterials {
    return {
      catalogJson: this.#catalogJson.slice(),
      signatureBundle: this.#signatureBundle,
      composeFiles: Array.from(this.#composeFiles.values(), (file) =>
        file.bytes.slice(),
      ),
    };
  }

  #resolveComposeFiles(actions: readonly ComposeManagerAction[]) {
    return activeComposeFiles(actions).map(({ path, digest }) => {
      if (!/^[0-9a-f]{64}$/.test(digest)) fail('compose_file');
      const entry = this.#data.compose_files[digest];
      if (!entry || entry.path !== path) fail('compose_file');
      return { digest, entry };
    });
  }

  /** @internal */
  async collectComposeFiles(
    { gateway, models }: GoldenEvidence,
    load: LoadCompose,
  ) {
    const selected = new Map<string, ComposeFile>();
    for (const report of [gateway, ...models]) {
      const manager = report.deployment.composeManager;
      if (!manager) continue;
      const files = this.#resolveComposeFiles(manager.actions);
      for (const { digest, entry } of files) selected.set(digest, entry);
    }
    for (const [digest, entry] of selected)
      this.#composeFiles.set(digest, await load(digest, entry));
  }

  #checkBoot(
    kind: DeploymentKind,
    {
      bootMeasurements: boot,
      deployment,
      report,
    }: VerifiedModelAttestation | VerifiedGatewayAttestation,
    decision: GoldenDecision,
  ): void {
    const {
      osImageHash,
      appId,
      mrKms,
      snpLaunchMeasurement: snp,
    } = deployment.runtimeMeasurements;
    const { keys } = this.#data;
    if (!appId || appId !== keys.app_ids[kind]) fail('keys');
    if (snp === undefined && (!mrKms || !keys.accepted_mr_kms.includes(mrKms)))
      fail('keys');

    const vm = bootVmConfig(report.vmConfig, kind, snp, boot);
    const hash = snp === undefined ? osImageHash : vm.os_image_hash;
    const os = typeof hash === 'string' && hash && this.#data.os_images[hash];
    if (!os || os.kind !== kind) fail('os_image');
    decision.check(os, 'os_image');

    const input = {
      vm,
      snp,
      registers: boot && tdxRegisters(boot),
      now: decision.now,
    };
    if (!os.shapes.some((shape) => matchesShape(shape, input))) fail('shape');
    this.#checkBootImages(kind, deployment, decision);
  }

  #checkBootImages(
    kind: DeploymentKind,
    deployment: MeasuredDeployment,
    decision: GoldenDecision,
  ) {
    const text = parseObject(deployment.appCompose)?.docker_compose_file;
    if (typeof text !== 'string') fail('image');
    const { refs, requiresManager } = composeImages(text);
    this.#checkImages(refs, decision);
    if (kind === 'inference' && requiresManager && !deployment.composeManager)
      fail('missing_manager');
  }

  #checkImages(refs: ImageRef[], decision: GoldenDecision) {
    for (const [name, digest] of refs)
      decision.check(this.#data.images[name]?.[digest], 'image');
  }

  async #checkReport(
    report: VerifiedModelAttestation | VerifiedGatewayAttestation,
    role: DeploymentKind,
    decision: GoldenDecision,
    loadCompose?: LoadCompose,
  ) {
    this.#checkBoot(role, report, decision);
    const { runtimeMeasurements, composeManager: manager } = report.deployment;
    const snp = runtimeMeasurements.snpLaunchMeasurement !== undefined;
    const mrKms = snp ? ('unavailable' as const) : ('verified' as const);
    if (!manager) return { boot: 'verified' as const, mrKms };
    if (snp) fail('unsupported_snp_manager');
    const id = runtimeMeasurements.instanceId;
    if (
      !id ||
      !/^[0-9a-f]{40}$/i.test(id) ||
      id.toLowerCase() !== manager.runtimeMeasurements.instanceId?.toLowerCase()
    )
      fail('instance_binding');

    return {
      boot: 'verified' as const,
      mrKms,
      composeManager: 'verified' as const,
      composeFiles: await this.#checkComposeFiles(
        manager.actions,
        decision,
        loadCompose,
      ),
    };
  }

  async #checkComposeFiles(
    actions: readonly ComposeManagerAction[],
    decision: GoldenDecision,
    loadCompose?: LoadCompose,
  ) {
    for (const action of actions) {
      if (action.action === 'compose_manager_started')
        this.#checkImages(imageRefs(action.image ?? ''), decision);
    }
    const files = this.#resolveComposeFiles(actions);
    if (!files.length) fail('compose_file');
    for (const { entry } of files) decision.check(entry, 'compose_file');
    const hashes: string[] = [];
    for (const { digest, entry } of files) {
      let file = this.#composeFiles.get(digest);
      if (file === undefined) {
        if (!loadCompose) fail('missing_compose_file');
        file = await loadCompose(digest, entry);
      }
      file.images ??= composeImages(file.text, true).refs;
      this.#checkImages(file.images, decision);
      hashes.push(digest);
    }
    return hashes.sort();
  }

  /** @internal */
  async match(
    result: GoldenEvidence,
    loadCompose?: LoadCompose,
  ): Promise<GoldenMeasurementsResult> {
    const decision = new GoldenDecision();
    const gateway = await this.#checkReport(
      result.gateway,
      'cloud_api',
      decision,
      loadCompose,
    );
    const models = [];
    for (const model of result.models)
      models.push(
        await this.#checkReport(model, 'inference', decision, loadCompose),
      );
    decision.finish();
    return {
      schemaVersion: this.#data.schema_version,
      digest: this.digest,
      publishedAt: this.#data.published_at,
      gateway,
      models,
    };
  }
}
