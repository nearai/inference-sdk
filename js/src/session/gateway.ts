import { verifyGateway } from '../attestation/gateway';
import { runDeploymentPolicy } from '../attestation/deployment';
import { verifyOhttpKeyConfig } from '../attestation/ohttp';
import type { InferenceConfig } from '../inference/options';
import { getCompletionSignature } from '../cloud-api/signature';
import type { CompletionSignature } from '../types/chat';
import { createOhttpFetch } from '../transport/ohttp';
import type { CompletionSignatureQuery } from '../types/cloud-api';
import type { DeploymentEvidence } from '../types/inference-client';
import type { VerifiedModelAttestation } from '../types/verification';
import { VerificationError, withPartialResult } from '../utils/errors';
import { collectVerifiedModels, routeFor, selectCandidate } from './candidates';
import type { GatewayTransport } from './transport';

export type Session = {
  signingAlgo: InferenceConfig['signingAlgo'];
  evidence: DeploymentEvidence;
  route: ReturnType<typeof routeFor>;
  fetch: typeof globalThis.fetch;
  fetchSignature: (
    query: CompletionSignatureQuery,
  ) => Promise<CompletionSignature>;
};

async function connectGateway(
  config: InferenceConfig,
  transport: GatewayTransport,
) {
  const { attestation, clientBinding } = await transport.report(
    config.cloud,
    config.signingAlgo,
  );
  const { policy, verifiers } = config.gatewayVerification ?? {};
  const gateway = await verifyGateway(
    {
      attestation,
      clientBinding,
      policy,
      verifiers,
    },
    config.defaultVerifiers,
  );
  if (gateway.signer.signingAlgo !== config.signingAlgo) {
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  }
  await runDeploymentPolicy(
    gateway.deployment,
    policy?.deployment?.bind(policy),
  );

  // Authenticate the peer before sending credentials. Only inference uses OHTTP.
  const fetch = transport.connect(clientBinding.spkiFingerprint);
  const cloud = { ...config.cloud, fetch };
  if (!config.ohttp) return { gateway, cloud, fetch };

  const { ohttpAttestation } = attestation;
  if (!ohttpAttestation)
    throw new VerificationError({ code: 'ohttp.attestation_required' });
  const keyConfig = verifyOhttpKeyConfig({
    ohttpAttestation,
    signer: gateway.signer,
  });
  return {
    gateway,
    cloud,
    fetch: createOhttpFetch({
      keyConfig,
      baseUrl: cloud.baseUrl,
      fetch,
      forwardedHeaders: [...cloud.request.defaultHeaders.keys()],
    }),
  };
}

export async function establishSession(
  model: string,
  config: InferenceConfig,
  transport: GatewayTransport,
): Promise<Session> {
  const { gateway, cloud, fetch } = await connectGateway(config, transport);
  const models: VerifiedModelAttestation[] = [];
  let route: Session['route'];
  try {
    await collectVerifiedModels(cloud, model, config, models);
    route = routeFor(models, config);
  } catch (error) {
    throw withPartialResult(error, { gateway, models, verifiedAt: Date.now() });
  }
  return {
    signingAlgo: config.signingAlgo,
    evidence: { gateway, models, verifiedAt: Date.now() },
    route,
    fetch,
    fetchSignature: (query) => getCompletionSignature(cloud, query),
  };
}

export function nextCandidate(session: Session): Session | undefined {
  const alternatives = session.route?.alternatives;
  if (!alternatives?.length) return;
  return { ...session, route: selectCandidate(alternatives, true) };
}
