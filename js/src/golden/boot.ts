import { Buffer } from 'buffer';
import * as v from 'valibot';
import type {
  RuntimeMeasurements,
  TdxBootMeasurements,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { composeImages } from './compose';
import {
  type DeploymentKind,
  fail,
  type GoldenDecision,
  isMapping,
} from './policy';
import type { Snapshot } from './signed-catalog';

type BootShape = Snapshot['os_images'][string]['shapes'][number];

const aliases: Record<string, string> = {
  vcpus: 'cpu_count',
  memory_bytes: 'memory_size',
  qemu: 'qemu_version',
  gpus: 'num_gpus',
  nvswitches: 'num_nvswitches',
};

const jsonObject = v.pipe(
  v.string(),
  v.parseJson(),
  v.custom<Record<string, unknown>>(isMapping),
);
function parseObject(text: unknown) {
  const parsed = v.safeParse(jsonObject, text);
  return parsed.success ? parsed.output : undefined;
}

// Offline reports carry measurements without the CPU tag from attestation.
type BootEvidence =
  { platform: 'tdx' } | { platform: 'snp'; measurement: string };

function bootEvidence(
  kind: DeploymentKind,
  boot: TdxBootMeasurements | undefined,
  { snpLaunchMeasurement }: RuntimeMeasurements,
): BootEvidence {
  if (snpLaunchMeasurement === undefined) return { platform: 'tdx' };
  if (
    kind !== 'inference' ||
    boot !== undefined ||
    !/^[0-9a-f]{96}$/.test(snpLaunchMeasurement)
  )
    fail('shape');
  return { platform: 'snp', measurement: snpLaunchMeasurement };
}

function bootVmConfig(
  text: string | undefined,
  platform: BootEvidence['platform'],
) {
  const vm = parseObject(text) ?? fail('shape');
  if (platform === 'tdx') return vm;

  // Only the nested SNP measurement supplies these constraints.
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
  evidence: BootEvidence;
  registers?: string[];
  vm: Record<string, unknown>;
  now: number;
};

function matchesMeasurements(
  shape: BootShape,
  { evidence, registers }: BootShapeInput,
) {
  if (shape.platform === 'snp')
    return (
      evidence.platform === 'snp' && shape.measurement === evidence.measurement
    );
  if (evidence.platform !== 'tdx' || !registers) return false;
  return shape.registers.every((value, i) => value === registers[i]);
}

function matchesShape(shape: BootShape, input: BootShapeInput) {
  if (!matchesMeasurements(shape, input)) return false;
  const { vm, now } = input;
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

export function verifyBoot(
  data: Snapshot,
  kind: DeploymentKind,
  {
    bootMeasurements: boot,
    deployment,
    report,
  }: VerifiedModelAttestation | VerifiedGatewayAttestation,
  decision: GoldenDecision,
) {
  const { appId, mrKms, osImageHash } = deployment.runtimeMeasurements;
  const { keys } = data;
  if (!appId || appId !== keys.app_ids[kind]) fail('keys');
  const evidence = bootEvidence(kind, boot, deployment.runtimeMeasurements);
  const { platform } = evidence;
  if (platform === 'tdx' && (!mrKms || !keys.accepted_mr_kms.includes(mrKms)))
    fail('keys');

  const vm = bootVmConfig(report.vmConfig, platform);
  const hash = platform === 'tdx' ? osImageHash : vm.os_image_hash;
  const os = typeof hash === 'string' && hash && data.os_images[hash];
  if (!os || os.kind !== kind) fail('os_image');
  decision.check(os, 'os_image');

  const registers = boot && tdxRegisters(boot);
  const input = { evidence, registers, vm, now: decision.now };
  if (!os.shapes.some((shape) => matchesShape(shape, input))) fail('shape');
  const text = parseObject(deployment.appCompose)?.docker_compose_file;
  if (typeof text !== 'string') fail('image');
  return { platform, ...composeImages(text) };
}
