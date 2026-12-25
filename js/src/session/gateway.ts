import { isPqAlgorithm } from '../algorithms';
import { runDeploymentPolicy } from '../attestation/deployment';
import { verifyGateway } from '../attestation/gateway';
import { verifyOhttpKeyConfig } from '../attestation/ohttp';
import { getCompletionSignature } from '../cloud-api/signature';
import type { DeploymentConfig } from '../inference/options';
import { createOhttpFetch } from '../transport/ohttp';
import type { CompletionSignature } from '../types/chat';
import type { CompletionSignatureQuery } from '../types/cloud-api';
import type { DeploymentEvidence } from '../types/inference-client';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { VerificationError, withPartialResult } from '../utils/errors';
import { collectVerifiedModels, routeFor, selectCandidate } from './candidates';
import type { GatewayTransport } from './transport';

export type Session = {
  signingAlgo: DeploymentConfig['signingAlgo'];
  evidence: DeploymentEvidence;
  route: ReturnType<typeof routeFor>;
  ohttpKeyConfig?: Uint8Array;
  fetch: typeof globalThis.fetch;
  fetchSignature: (
    query: CompletionSignatureQuery,
  ) => Promise<CompletionSignature>;
};

async function authenticateGateway(
  config: DeploymentConfig,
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

  return { gateway, clientBinding };
}

function inferenceFetch(
  config: DeploymentConfig,
  gateway: VerifiedGatewayAttestation,
  fetch: typeof globalThis.fetch,
) {
  if (!config.ohttp) return { fetch };

  const { ohttpAttestation } = gateway.report;
  if (!ohttpAttestation)
    throw new VerificationError({ code: 'ohttp.attestation_required' });
  const keyConfig = verifyOhttpKeyConfig({
    ohttpAttestation,
    signer: gateway.signer,
  });
  return {
    ohttpKeyConfig: keyConfig,
    fetch: createOhttpFetch({
      keyConfig,
      baseUrl: config.cloud.baseUrl,
      fetch,
      forwardedHeaders: [...config.cloud.request.defaultHeaders.keys()],
    }),
  };
}

export async function establishSession(
  model: string,
  config: DeploymentConfig,
  transport: GatewayTransport,
  cachedRoute?: Session['route'],
): Promise<Session> {
  const { gateway, clientBinding } = await authenticateGateway(
    config,
    transport,
  );
  const models: VerifiedModelAttestation[] = [];
  try {
    const connection = transport.connect(clientBinding.spkiFingerprint);
    const cloud = { ...config.cloud, fetch: connection };
    const transportOptions = inferenceFetch(config, gateway, connection);
    if (!cachedRoute) await collectVerifiedModels(cloud, model, config, models);
    const route = cachedRoute ?? routeFor(models, config);
    const reports =
      route && isPqAlgorithm(config.signingAlgo) ? [route.selected] : models;
    return {
      signingAlgo: config.signingAlgo,
      evidence: { gateway, models: reports, verifiedAt: Date.now() },
      route,
      ...transportOptions,
      fetchSignature: (query) =>
        getCompletionSignature(
          cloud,
          query,
          isPqAlgorithm(config.signingAlgo) && !!route,
        ),
    };
  } catch (error) {
    throw withPartialResult(error, { gateway, models, verifiedAt: Date.now() });
  }
}

export function nextCandidate(session: Session): Session | undefined {
  const alternatives = session.route?.alternatives;
  if (!alternatives?.length) return;
  const route = selectCandidate(alternatives, true);
  const evidence = isPqAlgorithm(session.signingAlgo)
    ? { ...session.evidence, models: [route.selected] }
    : session.evidence;
  return { ...session, route, evidence };
}
