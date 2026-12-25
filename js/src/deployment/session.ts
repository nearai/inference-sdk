import { getCompletionSignature } from '../cloud-api/signature';
import type { SigningAlgo } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type { CompletionSignatureQuery } from '../types/cloud-api';
import type { DeploymentEvidence } from '../types/deployment';
import type { VerifiedModelAttestation } from '../types/verification';
import { isPqAlgorithm } from '../utils/algorithms';
import { withPartialResult } from '../utils/errors';
import { connectGateway, type GatewayTransport } from './gateway';
import { verifyModels } from './models';
import type { DeploymentConfig } from './options';
import { modelRoute, type Route, selectRoute } from './route';

export type Session = {
  evidence: DeploymentEvidence;
  signingAlgo: SigningAlgo;
  route?: Route;
  ohttpKeyConfig?: Uint8Array;
  fetch: typeof globalThis.fetch;
  fetchSignature: (
    query: CompletionSignatureQuery,
  ) => Promise<CompletionSignature>;
};

export async function openSession(
  model: string,
  config: DeploymentConfig,
  transport: GatewayTransport,
  reuse?: Session,
): Promise<Session> {
  const { signingAlgo } = config;
  const { gateway, cloud, fetch, ohttpKeyConfig } = await connectGateway(
    config,
    transport,
  );
  const models: VerifiedModelAttestation[] = [];
  try {
    if (!reuse) await verifyModels({ model, config, cloud }, models);
    const route = reuse?.route ?? modelRoute(models, config);
    const selectedOnly = isPqAlgorithm(signingAlgo) && route !== undefined;
    const evidence = {
      gateway,
      models: selectedOnly ? [route.selected] : models,
      verifiedAt: reuse?.evidence.verifiedAt ?? Date.now(),
    };
    return {
      signingAlgo,
      evidence,
      route,
      fetch,
      ohttpKeyConfig,
      fetchSignature: (query) =>
        getCompletionSignature(cloud, query, selectedOnly),
    };
  } catch (error) {
    throw withPartialResult(error, { gateway, models, verifiedAt: Date.now() });
  }
}

export function nextCandidate(session: Session): Session | undefined {
  const remaining = session.route?.alternatives;
  if (!remaining?.length) return;
  const route = selectRoute(remaining, true);
  const evidence = isPqAlgorithm(session.signingAlgo)
    ? { ...session.evidence, models: [route.selected] }
    : session.evidence;
  return { ...session, route, evidence };
}
