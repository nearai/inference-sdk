import { runDeploymentPolicy } from '../attestation/deployment';
import { verifyGateway } from '../attestation/gateway';
import { verifyOhttpKeyConfig } from '../attestation/ohttp';
import type { CloudApiConnection } from '../cloud-api/connection';
import { createOhttpFetch } from '../transport/ohttp';
import type { SigningAlgo } from '../types/attestation-common';
import type { FetchedGatewayAttestation } from '../types/cloud-api';
import { VerificationError, withPartialResult } from '../utils/errors';
import type { DeploymentConfig } from './options';

export type GatewayTransport = {
  report(
    cloud: CloudApiConnection,
    signingAlgo: SigningAlgo,
  ): Promise<FetchedGatewayAttestation>;
  connect(fingerprint?: string): typeof globalThis.fetch;
};

export async function connectGateway(
  config: DeploymentConfig,
  transport: GatewayTransport,
) {
  const { cloud, signingAlgo, defaultVerifiers } = config;
  const { attestation, clientBinding } = await transport.report(
    cloud,
    signingAlgo,
  );
  const { policy, verifiers } = config.gatewayVerification ?? {};
  const gateway = await verifyGateway(
    { attestation, clientBinding, policy, verifiers },
    defaultVerifiers,
  );
  if (gateway.signer.signingAlgo !== signingAlgo)
    throw new VerificationError({ code: 'signature.signer_mismatch' });
  await runDeploymentPolicy(
    gateway.deployment,
    policy?.deployment?.bind(policy),
  );

  try {
    const connection = transport.connect(clientBinding.spkiFingerprint);
    const authenticated = { ...cloud, fetch: connection };
    if (!config.ohttp)
      return {
        gateway,
        cloud: authenticated,
        fetch: connection,
        ohttpKeyConfig: undefined,
      };
    const { ohttpAttestation } = gateway.report;
    if (!ohttpAttestation)
      throw new VerificationError({ code: 'ohttp.attestation_required' });
    const ohttpKeyConfig = verifyOhttpKeyConfig({
      ohttpAttestation,
      signer: gateway.signer,
    });
    // Only inference goes through the relay. Reports and signatures use the verified connection.
    const fetch = createOhttpFetch({
      keyConfig: ohttpKeyConfig,
      fetch: connection,
      baseUrl: cloud.baseUrl,
      forwardedHeaders: [...cloud.request.defaultHeaders.keys()],
    });
    return { gateway, cloud: authenticated, fetch, ohttpKeyConfig };
  } catch (error) {
    throw withPartialResult(error, {
      gateway,
      models: [],
      verifiedAt: Date.now(),
    });
  }
}
