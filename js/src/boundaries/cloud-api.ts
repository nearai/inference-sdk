import * as v from 'valibot';
import {
  CloudApiGatewayAttestationResponseSchema,
  CloudApiModelAttestationResponseSchema,
  CloudApiModelAttestationSchema,
  CloudApiModelCandidatesSchema,
  ModelAttestationCapabilitiesResponseSchema,
} from '../schemas/attestation';
import { CloudApiCompletionSignatureResultSchema } from '../schemas/inference';
import type {
  AttestationEvidence,
  SigningAlgo,
} from '../types/attestation-common';
import type { GatewayAttestation } from '../types/attestation-gateway';
import type { ModelAttestation } from '../types/attestation-model';
import type { CompletionSignature } from '../types/chat';
import type {
  CloudApiCompletionSignatureResult,
  CloudApiGatewayAttestation,
  CloudApiModelAttestation,
  ModelAttestationCapabilities,
} from '../types/cloud-api';
import type {
  OhttpAttestation,
  OhttpAttestationResponse,
} from '../types/ohttp';
import { signingAddressBytes } from '../utils/algorithms';
import { trimHexPrefix } from '../utils/common';
import { ApiError } from '../utils/errors';
import { describeExpected, describeValue } from './issues';

type CloudApiAttestation =
  CloudApiGatewayAttestation | CloudApiModelAttestation;

/**
 * Cloud API's HTTP response boundary.
 *
 * Each endpoint is decoded once from JSON wire data into its public SDK value.
 * The request helper owns transport and JSON errors; this module owns wire
 * shape, JSON-in-JSON `tcb_info`, and the snake_case-to-domain mapping.
 */
function decodeWire<T>(
  schema: v.GenericSchema<unknown, T>,
  value: unknown,
  fallbackPath: string,
  prefix?: string,
): T {
  const parsed = v.safeParse(schema, value);
  if (!parsed.success) {
    const issue = parsed.issues[0];
    throw invalidCloudApiResponse(
      issuePath(issue, fallbackPath, prefix),
      describeExpected(issue.expected),
      issue.input,
    );
  }
  return parsed.output;
}

export function decodeModelAttestationCapabilities(
  value: unknown,
): ModelAttestationCapabilities {
  return decodeWire(
    ModelAttestationCapabilitiesResponseSchema,
    value,
    'model metadata',
  ).metadata;
}

/** Decode the model reports returned by the Gateway. */
export function decodeModelAttestationReport(
  value: unknown,
): readonly ModelAttestation[] {
  const report = decodeWire(
    CloudApiModelAttestationResponseSchema,
    value,
    'model attestation report',
  );
  return report.model_attestations.map((attestation, index) =>
    mapModelAttestation(attestation, `model_attestations[${index}]`),
  );
}

/** Decode ephemeral replicas independently, retaining the first error if none are usable. */
export function decodeEphemeralCandidates(
  value: unknown,
): readonly ModelAttestation[] {
  const report = decodeWire(
    CloudApiModelCandidatesSchema,
    value,
    'model attestation report',
  );
  const reports: ModelAttestation[] = [];
  let firstError: ApiError | undefined;
  for (const [index, entry] of report.model_attestations.entries()) {
    const path = `model_attestations[${index}]`;
    try {
      const attestation = decodeWire(
        CloudApiModelAttestationSchema,
        entry,
        'model attestation',
        path,
      );
      reports.push(mapModelAttestation(attestation, path));
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      firstError ??= error;
    }
  }
  if (!reports.length && firstError) throw firstError;
  return reports;
}

/** Decode a Gateway attestation report from Cloud API JSON. */
export function decodeGatewayAttestationReport(
  value: unknown,
): GatewayAttestation {
  const { gateway_attestation, ohttp_attestation } = decodeWire(
    CloudApiGatewayAttestationResponseSchema,
    value,
    'gateway attestation report',
  );
  return {
    ...mapGatewayAttestation(gateway_attestation, 'gateway_attestation'),
    ...(ohttp_attestation === undefined
      ? {}
      : {
          ohttpAttestation: mapOhttpAttestation(ohttp_attestation),
        }),
  };
}

function mapOhttpAttestation(
  attestation: OhttpAttestationResponse,
): OhttpAttestation {
  return {
    signingAlgo: attestation.signing_algo,
    signingKey: validateWireHex({
      value: attestation.signing_key,
      label: 'ohttp_attestation.signing_key',
      expected: '32-byte hexadecimal Ed25519 public key',
      expectedBytes: 32,
    }),
    keyConfig: validateWireHex({
      value: attestation.key_config,
      label: 'ohttp_attestation.key_config',
      expected: 'non-empty hexadecimal OHTTP key configuration',
    }),
    signature: validateWireHex({
      value: attestation.signature,
      label: 'ohttp_attestation.signature',
      expected: '64-byte hexadecimal Ed25519 signature',
      expectedBytes: 64,
    }),
  };
}

/** Decode a Cloud API completion signature or report an unavailable signature. */
export function decodeCompletionSignature(value: unknown): CompletionSignature {
  return mapCompletionSignature(
    decodeWire(CloudApiCompletionSignatureResultSchema, value, 'signature'),
  );
}

/** Map a decoded wire signature without parsing an HTTP response a second time. */
function mapCompletionSignature(
  response: CloudApiCompletionSignatureResult,
): CompletionSignature {
  if ('error_code' in response) {
    throw new ApiError({
      code: 'api.completion_signature_unavailable',
      details: {
        providerErrorCode: response.error_code,
        providerMessage: response.message,
      },
    });
  }
  return {
    kind: response.signature_kind,
    signedText: response.text,
    signature: response.signature,
    signer: mapSigner(response, 'signature'),
  };
}

function mapModelAttestation(
  attestation: CloudApiModelAttestation,
  label: string,
): ModelAttestation {
  if (
    attestation.dstack_attestation === undefined &&
    (!attestation.intel_quote || attestation.event_log === undefined)
  ) {
    throw invalidCloudApiResponse(
      label,
      'dstack_attestation or an Intel quote and event log',
      attestation,
    );
  }
  const evidence = mapAttestationEvidence(attestation, label);
  return {
    ...evidence,
    ...(attestation.dstack_attestation === undefined
      ? {}
      : { dstackAttestation: attestation.dstack_attestation }),
    ...(attestation.model_name === undefined
      ? {}
      : { modelName: attestation.model_name }),
    ...(attestation.key_mode === undefined
      ? {}
      : { keyMode: attestation.key_mode }),
    ...(attestation.encryption_public_key === undefined
      ? {}
      : {
          encryptionPublicKey: validateWireHex({
            value: attestation.encryption_public_key,
            label: `${label}.encryption_public_key`,
            expected: 'a hexadecimal model encryption public key',
          }),
        }),
    ...(attestation.signing_public_key === undefined
      ? {}
      : {
          signingPublicKey: validateWireHex({
            value: attestation.signing_public_key,
            label: `${label}.signing_public_key`,
            expected: 'non-empty hexadecimal model public key',
          }),
        }),
    ...(attestation.report_data === undefined
      ? {}
      : { reportedQuoteData: attestation.report_data }),
    ...(attestation.nvidia_payload === undefined
      ? {}
      : { nvidiaPayload: attestation.nvidia_payload }),
    ...(attestation.compose_manager_attestation === undefined
      ? {}
      : {
          composeManagerAttestation: {
            actions: attestation.compose_manager_attestation.actions,
            actionsHash: attestation.compose_manager_attestation.actions_hash,
            nonce: attestation.compose_manager_attestation.nonce,
            intelQuote: attestation.compose_manager_attestation.quote,
            eventLog: attestation.compose_manager_attestation.event_log,
            reportedQuoteData:
              attestation.compose_manager_attestation.report_data,
          },
        }),
  };
}

function mapGatewayAttestation(
  attestation: CloudApiGatewayAttestation,
  label: string,
): GatewayAttestation {
  return {
    ...mapAttestationEvidence(attestation, label),
    ...(attestation.signing_public_key === undefined
      ? {}
      : {
          signingPublicKey: validateWireHex({
            value: attestation.signing_public_key,
            label: `${label}.signing_public_key`,
            expected: 'a hexadecimal gateway signing public key',
          }),
        }),
    reportedQuoteData: attestation.report_data,
    ...(attestation.tls_cert_fingerprint === undefined
      ? {}
      : { spkiFingerprint: attestation.tls_cert_fingerprint }),
  };
}

function mapAttestationEvidence(
  attestation: CloudApiAttestation,
  label: string,
): AttestationEvidence {
  const signer = mapSigner(attestation, label);
  return {
    nonce: validateWireHex({
      value: attestation.request_nonce,
      label: `${label}.request_nonce`,
      expected: '32-byte hexadecimal nonce',
      expectedBytes: 32,
    }),
    signer,
    intelQuote: attestation.intel_quote ?? '',
    eventLog: attestation.event_log ?? [],
    appCompose: attestation.info.tcb_info.app_compose,
    ...(typeof attestation.info.vm_config === 'string'
      ? { vmConfig: attestation.info.vm_config }
      : {}),
  };
}

type WireSigner = {
  signing_algo: SigningAlgo;
  signing_address: string;
};

function mapSigner(wire: WireSigner, label: string) {
  const signingAlgo = wire.signing_algo;
  const expectedBytes = signingAddressBytes[signingAlgo];
  const signingAddress = validateWireHex({
    value: wire.signing_address,
    label: `${label}.signing_address`,
    expected: `${expectedBytes}-byte hexadecimal signing address`,
    expectedBytes,
  });
  return { signingAlgo, signingAddress };
}

type ValidateWireHexParams = {
  value: string;
  label: string;
  expected: string;
  expectedBytes?: number;
};

function validateWireHex({
  value,
  label,
  expected,
  expectedBytes,
}: ValidateWireHexParams): string {
  const normalized = trimHexPrefix(value);
  const validLength =
    expectedBytes === undefined
      ? normalized.length % 2 === 0
      : normalized.length === expectedBytes * 2;
  if (!validLength || !/^[0-9a-fA-F]+$/.test(normalized)) {
    throw invalidCloudApiResponse(label, expected, value);
  }
  return value;
}

function invalidCloudApiResponse(
  path: string,
  expected: string,
  value: unknown,
): ApiError {
  return new ApiError({
    code: 'api.invalid_response',
    details: { path, expected, actual: describeValue(value) },
  });
}

function issuePath(
  issue: v.BaseIssue<unknown>,
  fallbackPath: string,
  prefix = '',
): string {
  const path = v.getDotPath(issue);
  if (!path) return prefix || fallbackPath;
  let formatted = prefix;
  for (const segment of path.split('.')) {
    if (/^[0-9]+$/.test(segment)) formatted += `[${segment}]`;
    else formatted += formatted ? `.${segment}` : segment;
  }
  return formatted;
}
