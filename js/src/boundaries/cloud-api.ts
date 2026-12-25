import * as v from 'valibot';
import {
  CloudApiCompletionSignatureResultSchema,
  CloudApiGatewayAttestationResponseSchema,
  CloudApiModelAttestationResponseSchema,
  CloudApiModelMetadataResponseSchema,
  ModelCatalogEntrySchema,
  ModelCatalogSchema,
  ModelListSchema,
} from '../schemas';
import type {
  AttestationEvidence,
  SigningIdentity,
} from '../types/attestation-common';
import type { GatewayAttestation } from '../types/attestation-gateway';
import type { ModelAttestation } from '../types/attestation-model';
import type { CompletionSignature } from '../types/chat';
import type {
  CloudApiCompletionSignatureResult,
  CloudApiGatewayAttestation,
  CloudApiModelAttestation,
  ModelCatalog,
  ModelCatalogEntry,
  ModelList,
  ModelMetadata,
} from '../types/cloud-api';
import type {
  OhttpAttestation,
  OhttpAttestationResponse,
} from '../types/ohttp';
import { trimHexPrefix } from '../utils/common';
import { ApiError } from '../utils/errors';

type ModelReport = Omit<CloudApiModelAttestation, 'signing_algo'> & {
  signing_algo: SigningIdentity['signingAlgo'];
};

type CloudApiAttestation = CloudApiGatewayAttestation | ModelReport;

type MapAttestationEvidenceParams = {
  attestation: CloudApiAttestation;
  label: string;
};

type ValidateWireSigningAddressParams = {
  signingAddress: string;
  signingAlgo: SigningIdentity['signingAlgo'];
  label: string;
};

type InvalidCloudApiResponseParams =
  | {
      issue: v.BaseIssue<unknown>;
      fallbackPath: string;
    }
  | {
      path: string;
      expected: string;
      value: unknown;
    };

/**
 * Cloud API's HTTP response boundary.
 *
 * Each endpoint is decoded once from JSON wire data into its public SDK value.
 * The request helper owns transport and JSON errors; this module owns wire
 * shape, JSON-in-JSON `tcb_info`, and the snake_case-to-domain mapping.
 */
export function decodeModelCatalog(value: unknown): ModelCatalog {
  const parsed = v.safeParse(ModelCatalogSchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'model catalog',
    });
  }
  return parsed.output;
}

export function decodeModelCatalogEntry(value: unknown): ModelCatalogEntry {
  const parsed = v.safeParse(ModelCatalogEntrySchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'model catalog entry',
    });
  }
  return parsed.output;
}

export function decodeModelList(value: unknown): ModelList {
  const parsed = v.safeParse(ModelListSchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'model list',
    });
  }
  return parsed.output;
}

export function decodeModelMetadata(value: unknown): ModelMetadata {
  const parsed = v.safeParse(CloudApiModelMetadataResponseSchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'model metadata',
    });
  }
  return parsed.output.metadata;
}

/** Decode the model reports returned by the Gateway. */
export function decodeModelAttestationReport(
  value: unknown,
  allowPartial = false,
): readonly ModelAttestation[] {
  if (allowPartial) {
    const envelope = v.safeParse(
      v.object({ model_attestations: v.optional(v.array(v.unknown()), []) }),
      value,
    );
    if (!envelope.success) {
      throw invalidCloudApiResponse({
        issue: envelope.issues[0],
        fallbackPath: 'model attestation report',
      });
    }
    const reports: ModelAttestation[] = [];
    let firstError: ApiError | undefined;
    for (const entry of envelope.output.model_attestations) {
      try {
        reports.push(
          ...decodeModelAttestationReport({ model_attestations: [entry] }),
        );
      } catch (error) {
        if (!(error instanceof ApiError)) throw error;
        firstError ??= error;
      }
    }
    if (reports.length === 0 && firstError) throw firstError;
    return reports;
  }
  const parsed = v.safeParse(CloudApiModelAttestationResponseSchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'model attestation report',
    });
  }
  return parsed.output.model_attestations.map((attestation, index) =>
    mapModelAttestation(attestation, `model_attestations[${index}]`),
  );
}

/** Decode a Gateway attestation report from Cloud API JSON. */
export function decodeGatewayAttestationReport(
  value: unknown,
): GatewayAttestation {
  const parsed = v.safeParse(CloudApiGatewayAttestationResponseSchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'gateway attestation report',
    });
  }
  return {
    ...mapGatewayAttestation(
      parsed.output.gateway_attestation,
      'gateway_attestation',
    ),
    ...(parsed.output.ohttp_attestation === undefined
      ? {}
      : {
          ohttpAttestation: mapOhttpAttestation(
            parsed.output.ohttp_attestation,
          ),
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
  const parsed = v.safeParse(CloudApiCompletionSignatureResultSchema, value);
  if (!parsed.success) {
    throw invalidCloudApiResponse({
      issue: parsed.issues[0],
      fallbackPath: 'signature',
    });
  }
  return mapCompletionSignature(parsed.output);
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
    signer: {
      signingAlgo: response.signing_algo,
      signingAddress: validateWireSigningAddress({
        signingAddress: response.signing_address,
        signingAlgo: response.signing_algo,
        label: 'signature.signing_address',
      }),
    },
  };
}

export function mapModelAttestation(
  attestation: CloudApiModelAttestation,
  label: string,
): ModelAttestation {
  if (
    attestation.dstack_attestation === undefined &&
    (!attestation.intel_quote || attestation.event_log === undefined)
  ) {
    throw invalidCloudApiResponse({
      path: label,
      expected: 'dstack_attestation or an Intel quote and event log',
      value: attestation,
    });
  }
  const evidence = mapAttestationEvidence({ attestation, label });
  return {
    ...evidence,
    ...(attestation.dstack_attestation === undefined
      ? {}
      : { dstackAttestation: attestation.dstack_attestation }),
    ...(attestation.encryption_public_key === undefined
      ? {}
      : { encryptionPublicKey: attestation.encryption_public_key }),
    ...(attestation.model_name === undefined
      ? {}
      : { modelName: attestation.model_name }),
    ...(attestation.key_mode === undefined
      ? {}
      : { keyMode: attestation.key_mode }),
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
    ...mapAttestationEvidence({ attestation, label }),
    reportedQuoteData: attestation.report_data,
    ...(attestation.signing_public_key === undefined
      ? {}
      : { signingPublicKey: attestation.signing_public_key }),
    ...(attestation.tls_cert_fingerprint === undefined
      ? {}
      : { spkiFingerprint: attestation.tls_cert_fingerprint }),
  };
}

function mapAttestationEvidence({
  attestation,
  label,
}: MapAttestationEvidenceParams): AttestationEvidence {
  const signingAlgo = attestation.signing_algo;
  const signingAddress = validateWireSigningAddress({
    signingAddress: attestation.signing_address,
    signingAlgo,
    label: `${label}.signing_address`,
  });
  return {
    nonce: validateWireNonce(
      attestation.request_nonce,
      `${label}.request_nonce`,
    ),
    signer: { signingAlgo, signingAddress },
    intelQuote: attestation.intel_quote ?? '',
    eventLog: attestation.event_log ?? [],
    appCompose: attestation.info.tcb_info.app_compose,
    ...(typeof attestation.info.vm_config === 'string'
      ? { vmConfig: attestation.info.vm_config }
      : {}),
  };
}

function validateWireNonce(value: string, label: string): string {
  const normalized = trimHexPrefix(value);
  if (normalized.length !== 64 || !/^[0-9a-fA-F]+$/.test(normalized)) {
    throw invalidCloudApiResponse({
      path: label,
      expected: '32-byte hexadecimal nonce',
      value,
    });
  }
  return value;
}

function validateWireSigningAddress({
  signingAddress,
  signingAlgo,
  label,
}: ValidateWireSigningAddressParams): string {
  const normalized = trimHexPrefix(signingAddress);
  const expectedBytes =
    signingAlgo === 'ecdsa' ? 20 : signingAlgo === 'ed25519' ? 32 : 64;
  if (
    normalized.length !== expectedBytes * 2 ||
    !/^[0-9a-fA-F]+$/.test(normalized)
  ) {
    throw invalidCloudApiResponse({
      path: label,
      expected: `${expectedBytes}-byte hexadecimal signing address`,
      value: signingAddress,
    });
  }
  return signingAddress;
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
  const hasExpectedLength =
    expectedBytes === undefined || normalized.length === expectedBytes * 2;
  if (
    normalized.length === 0 ||
    normalized.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(normalized) ||
    !hasExpectedLength
  ) {
    throw invalidCloudApiResponse({ path: label, expected, value });
  }
  return value;
}

function invalidCloudApiResponse({
  ...params
}: InvalidCloudApiResponseParams): ApiError {
  const details =
    'issue' in params
      ? {
          path: issuePath(params.issue, params.fallbackPath),
          expected: describeExpected(params.issue.expected),
          actual: describeValue(params.issue.input),
        }
      : {
          path: params.path,
          expected: params.expected,
          actual: describeValue(params.value),
        };
  return new ApiError({
    code: 'api.invalid_response',
    details,
  });
}

function issuePath(issue: v.BaseIssue<unknown>, fallbackPath: string): string {
  const path = v.getDotPath(issue);
  if (!path) {
    return fallbackPath;
  }
  return path
    .split('.')
    .reduce(
      (formatted, segment) =>
        /^[0-9]+$/.test(segment)
          ? `${formatted}[${segment}]`
          : formatted.length === 0
            ? segment
            : `${formatted}.${segment}`,
      '',
    );
}

function describeExpected(expected: string | null): string {
  switch (expected) {
    case null:
      return 'valid input';
    case 'Object':
      return 'object';
    case 'Array':
      return 'array';
    case 'string':
      return 'string';
    case 'boolean':
      return 'boolean';
    default:
      return expected;
  }
}

function describeValue(value: unknown): string {
  if (value === null) {
    return 'null';
  }
  if (Array.isArray(value)) {
    return 'array';
  }
  return typeof value;
}
