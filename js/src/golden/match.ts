import type { ComposeManagerAction } from '../types/compose-manager';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { verifyBoot } from './boot';
import {
  activeComposeFiles,
  composeImages,
  type ImageRef,
  imageRefs,
  type LoadCompose,
} from './compose';
import {
  type DeploymentKind,
  fail,
  GoldenDecision,
  type GoldenEvidence,
} from './policy';
import type { Snapshot } from './signed-catalog';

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

type MatchContext = {
  data: Snapshot;
  decision: GoldenDecision;
  loadCompose: LoadCompose;
};

export async function matchCatalog(
  data: Snapshot,
  digest: string,
  { gateway, models }: GoldenEvidence,
  loadCompose: LoadCompose,
): Promise<GoldenMeasurementsResult> {
  const context = { data, decision: new GoldenDecision(), loadCompose };
  const gatewayResult = await checkReport(context, 'cloud_api', gateway);
  const modelResults: GoldenMeasurementsReport[] = [];
  for (const report of models)
    modelResults.push(await checkReport(context, 'inference', report));
  context.decision.finish();
  return {
    schemaVersion: data.schema_version,
    digest,
    publishedAt: data.published_at,
    gateway: gatewayResult,
    models: modelResults,
  };
}

async function checkReport(
  context: MatchContext,
  role: DeploymentKind,
  report: VerifiedGatewayAttestation | VerifiedModelAttestation,
): Promise<GoldenMeasurementsReport> {
  const { platform, refs, requiresManager } = verifyBoot(
    context.data,
    role,
    report,
    context.decision,
  );
  checkImages(context, refs);

  const { runtimeMeasurements, composeManager } = report.deployment;
  const mrKms = platform === 'snp' ? 'unavailable' : 'verified';
  if (!composeManager) {
    if (role === 'inference' && requiresManager) fail('missing_manager');
    return { boot: 'verified', mrKms };
  }
  if (platform === 'snp') fail('unsupported_snp_manager');
  requireSameInstance(
    runtimeMeasurements.instanceId,
    composeManager.runtimeMeasurements.instanceId,
  );
  const composeFiles = await checkComposeFiles(context, composeManager.actions);
  return { boot: 'verified', mrKms, composeManager: 'verified', composeFiles };
}

function requireSameInstance(model?: string, manager?: string) {
  if (!model || !/^[0-9a-f]{40}$/i.test(model)) fail('instance_binding');
  if (model.toLowerCase() !== manager?.toLowerCase()) fail('instance_binding');
}

function checkImages({ data, decision }: MatchContext, refs: ImageRef[]) {
  for (const [name, digest] of refs)
    decision.check(data.images[name]?.[digest], 'image');
}

export function resolveComposeFiles(
  data: Snapshot,
  actions: readonly ComposeManagerAction[],
) {
  return activeComposeFiles(actions).map(({ path, digest }) => {
    if (!/^[0-9a-f]{64}$/.test(digest)) fail('compose_file');
    const entry = data.compose_files[digest];
    if (!entry || entry.path !== path) fail('compose_file');
    return { digest, entry };
  });
}

async function checkComposeFiles(
  context: MatchContext,
  actions: readonly ComposeManagerAction[],
) {
  for (const action of actions) {
    if (action.action === 'compose_manager_started')
      checkImages(context, imageRefs(action.image ?? ''));
  }
  const { data, decision, loadCompose } = context;
  const files = resolveComposeFiles(data, actions);
  if (!files.length) fail('compose_file');
  for (const { entry } of files) decision.check(entry, 'compose_file');

  const hashes: string[] = [];
  for (const { digest, entry } of files) {
    const file = await loadCompose(digest, entry);
    file.images ??= composeImages(file.text, true).refs;
    checkImages(context, file.images);
    hashes.push(digest);
  }
  return hashes.sort();
}
