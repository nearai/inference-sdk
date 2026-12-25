import {
  decodeEphemeralCandidates,
  decodeGatewayAttestationReport,
  decodeModelAttestationReport,
} from '../boundaries/cloud-api';
import { validateApiSigningAddress } from '../boundaries/signing-address';
import type {
  FetchedGatewayAttestation,
  FetchedModelAttestations,
  FetchModelAttestationsParams,
  GatewayAttestationQuery,
  ModelAttestationsQuery,
} from '../types/cloud-api';
import { generateNonce, trimHexPrefix } from '../utils/common';
import { ApiError, invalidInput } from '../utils/errors';
import {
  type CloudApiConnection,
  createCloudApiRequest,
  getCloudApiJson,
  metadataLimit,
  NO_ALIASING_HEADER,
  requestCloudApiJson,
  resolveCloudApiOptions,
} from './connection';

/** Internal response shape used by the Node client to attach its TLS peer. */
export type GatewayAttestationHttpResponse = {
  readonly response: Response;
  readonly peerSpkiFingerprint?: string;
};

export type GatewayRequest = (
  request: Request,
  capturePeerSpkiFingerprint: boolean,
) => Promise<GatewayAttestationHttpResponse>;

export async function requestGatewayAttestation(
  request: Request,
): Promise<GatewayAttestationHttpResponse> {
  return { response: await globalThis.fetch(request) };
}

/**
 * Fetch standalone Gateway evidence. A returned SPKI fingerprint selects
 * the TLS-bound quote layout during `verifyGatewayAttestation`.
 */
export async function getGatewayAttestation(
  cloud: CloudApiConnection,
  { signingAlgo, includeSpkiFingerprint = false }: GatewayAttestationQuery = {},
  send: GatewayRequest = requestGatewayAttestation,
): Promise<FetchedGatewayAttestation> {
  const clientNonce = generateNonce();
  const url = new URL('attestation/report', cloud.baseUrl);
  url.searchParams.set('nonce', clientNonce);
  if (signingAlgo !== undefined) {
    url.searchParams.set('signing_algo', signingAlgo);
  }
  url.searchParams.set(
    'include_tls_fingerprint',
    String(includeSpkiFingerprint),
  );

  // Gateway bootstrap uses its own transport and omits credentials.
  const request = createCloudApiRequest(cloud.request, {
    url,
    authenticate: false,
  });
  const { result, data } = await requestCloudApiJson(
    request,
    'gateway_attestation',
    cloud.maxRetries,
    () => send(request, includeSpkiFingerprint),
    metadataLimit(signingAlgo),
  );
  const attestation = decodeGatewayAttestationReport(data);
  const responseIncludesSpkiFingerprint =
    attestation.spkiFingerprint !== undefined;
  if (responseIncludesSpkiFingerprint !== includeSpkiFingerprint) {
    throw new ApiError({
      code: 'api.invalid_response',
      details: {
        path: 'gateway_attestation.tls_cert_fingerprint',
        expected: includeSpkiFingerprint ? 'present' : 'missing',
        actual: responseIncludesSpkiFingerprint ? 'present' : 'missing',
      },
    });
  }
  requireMatchingApiNonce(
    attestation.nonce,
    clientNonce,
    'gateway_attestation',
  );
  return {
    attestation,
    clientBinding: {
      nonce: clientNonce,
      ...(result.peerSpkiFingerprint === undefined
        ? {}
        : { spkiFingerprint: result.peerSpkiFingerprint }),
    },
  };
}

export function validateModelKeyMode(
  mode: ModelAttestationsQuery['keyMode'],
  field: 'keyMode' | 'modelKeyMode',
) {
  if (mode !== undefined && mode !== 'ephemeral') {
    throw invalidInput({
      field,
      reason: 'unsupported_value',
      expected: 'ephemeral',
      actual: String(mode),
    });
  }
}

function resolveModelQuery({
  model,
  signingAlgo,
  signingAddress,
  keyMode,
}: ModelAttestationsQuery) {
  if (!model) {
    throw new ApiError({
      code: 'api.invalid_input',
      details: { field: 'model', reason: 'missing_model' },
    });
  }
  validateModelKeyMode(keyMode, 'keyMode');
  const ephemeral =
    keyMode === 'ephemeral'
      ? {
          ephemeralModel: model,
          ephemeralSigningAlgo: signingAlgo ?? ('ed25519' as const),
        }
      : undefined;
  const algorithm = ephemeral?.ephemeralSigningAlgo ?? signingAlgo;
  if (signingAddress !== undefined) {
    validateApiSigningAddress({
      signingAddress,
      signingAlgo: algorithm,
      field: 'signingAddress',
    });
  }
  return { model, signingAddress, signingAlgo: algorithm, ephemeral };
}

/** Fetch candidates and the client values needed to verify their report data. */
export async function getModelAttestations(
  cloud: CloudApiConnection,
  query: ModelAttestationsQuery,
): Promise<FetchedModelAttestations> {
  const { model, signingAddress, signingAlgo, ephemeral } =
    resolveModelQuery(query);
  const nonce = generateNonce();
  const url = new URL('attestation/report', cloud.baseUrl);
  url.searchParams.set('model', model);
  url.searchParams.set('provider', 'near');
  url.searchParams.set('nonce', nonce);
  url.searchParams.set('include_tls_fingerprint', 'false');
  if (ephemeral) url.searchParams.set('key_mode', 'ephemeral');
  if (signingAlgo !== undefined)
    url.searchParams.set('signing_algo', signingAlgo);
  if (signingAddress !== undefined)
    url.searchParams.set('signing_address', signingAddress);

  const report = await getCloudApiJson(cloud, {
    url,
    resource: 'model_attestation',
    limit: metadataLimit(signingAlgo),
    extraHeaders: { [NO_ALIASING_HEADER]: 'true' },
  });
  // Ephemeral candidates bind the challenge inside their attested report data.
  if (ephemeral) {
    return {
      attestations: decodeEphemeralCandidates(report),
      clientBinding: { nonce, ...ephemeral },
    };
  }
  const attestations = decodeModelAttestationReport(report);
  for (const attestation of attestations) {
    requireMatchingApiNonce(attestation.nonce, nonce, 'model_attestation');
  }
  return { attestations, clientBinding: { nonce } };
}

/** Fetch model reports bound to a fresh nonce. */
export async function fetchModelAttestations(
  options: FetchModelAttestationsParams,
): Promise<FetchedModelAttestations> {
  return getModelAttestations(resolveCloudApiOptions(options), options);
}

// The decoder validates the wire format. Generated nonces are lowercase hex.
function requireMatchingApiNonce(
  reportedNonce: string,
  requestedNonce: string,
  resource: 'model_attestation' | 'gateway_attestation',
): void {
  if (trimHexPrefix(reportedNonce).toLowerCase() !== requestedNonce) {
    throw new ApiError({ code: 'api.nonce_mismatch', details: { resource } });
  }
}
