import * as v from 'valibot';
import type { ComposeManagerAction } from '../types/compose-manager';
import { objectSchema, SigningAlgoSchema } from './shared';

export const ModelAttestationCapabilitiesResponseSchema = objectSchema({
  metadata: objectSchema({
    providerType: v.string(),
    attestationSupported: v.boolean(),
  }),
});

export const AttestationEventLogSchema = v.union([
  v.string(),
  // The event log is opaque JSON at the wire boundary. Its event-specific
  // structure is validated while replaying measurements.
  v.pipe(v.array(v.unknown()), v.readonly()),
]);

export const CloudApiTcbInfoSchema = objectSchema({
  app_compose: v.string(),
});

const CloudApiTcbInfoJsonSchema = v.pipe(
  v.string(),
  v.parseJson(),
  CloudApiTcbInfoSchema,
);

export const CloudApiInfoSchema = objectSchema({
  // Cloud API has returned this field both as an object and as a JSON string.
  // Decode either wire form into the same object before domain mapping.
  vm_config: v.optional(v.unknown()),
  tcb_info: v.union([CloudApiTcbInfoSchema, CloudApiTcbInfoJsonSchema]),
});

// Cloud API may encode optional evidence as either a missing field or JSON
// null. Canonicalize both at the HTTP boundary so public SDK values only use
// the ordinary JavaScript absence state.
const OptionalCloudApiStringSchema = v.pipe(
  v.optional(v.nullable(v.string())),
  v.transform((value) => value ?? undefined),
);

export const ComposeManagerActionFieldsSchema = objectSchema({
  action: v.string(),
  timestamp: v.string(),
  image: v.optional(v.string()),
  commit: v.optional(v.string()),
  file: v.optional(v.string()),
  file_sha256: v.optional(v.string()),
  services: v.optional(v.array(v.string())),
});

export const ComposeManagerActionValueSchema = v.union([
  v.string(),
  v.array(v.string()),
]);
const ComposeManagerActionValuesSchema = v.array(
  ComposeManagerActionValueSchema,
);

// Validate without rebuilding the action: object/record schemas filter keys
// such as __proto__, but every signed field must participate in its hash.
export const ComposeManagerActionSchema = v.custom<ComposeManagerAction>(
  (value) =>
    v.is(ComposeManagerActionFieldsSchema, value) &&
    v.is(ComposeManagerActionValuesSchema, Object.values(value)),
);

export const ComposeManagerAttestationSchema = objectSchema({
  actions: v.array(ComposeManagerActionSchema),
  actions_hash: v.string(),
  nonce: v.string(),
  quote: v.string(),
  event_log: AttestationEventLogSchema,
  report_data: OptionalCloudApiStringSchema,
});

const OptionalComposeManagerAttestationSchema = v.pipe(
  v.optional(v.nullable(ComposeManagerAttestationSchema)),
  v.transform((value) => value ?? undefined),
);

export const OhttpAttestationSchema = objectSchema({
  signing_algo: v.literal('ed25519'),
  signing_key: v.string(),
  key_config: v.string(),
  signature: v.string(),
});

const OptionalOhttpAttestationSchema = v.pipe(
  v.optional(v.nullable(OhttpAttestationSchema)),
  v.transform((value) => value ?? undefined),
);

const CloudApiAttestationEntries = {
  request_nonce: v.string(),
  signing_algo: SigningAlgoSchema,
  signing_address: v.string(),
  intel_quote: v.string(),
  event_log: AttestationEventLogSchema,
  info: CloudApiInfoSchema,
  tls_cert_fingerprint: OptionalCloudApiStringSchema,
  report_data: OptionalCloudApiStringSchema,
};

export const CloudApiModelAttestationSchema = objectSchema({
  ...CloudApiAttestationEntries,
  intel_quote: v.optional(v.string()),
  event_log: v.optional(AttestationEventLogSchema),
  dstack_attestation: v.optional(v.pipe(v.string(), v.minLength(1))),
  model_name: OptionalCloudApiStringSchema,
  key_mode: v.optional(v.string()),
  nvidia_payload: OptionalCloudApiStringSchema,
  signing_public_key: OptionalCloudApiStringSchema,
  encryption_public_key: OptionalCloudApiStringSchema,
  compose_manager_attestation: OptionalComposeManagerAttestationSchema,
});

export const CloudApiGatewayAttestationSchema = objectSchema({
  signing_public_key: OptionalCloudApiStringSchema,
  ...CloudApiAttestationEntries,
  report_data: v.string(),
});

// Cloud API omits the collection when no model provider produced evidence.
export const CloudApiModelAttestationResponseSchema = objectSchema({
  model_attestations: v.optional(v.array(CloudApiModelAttestationSchema), []),
});

// Decode ephemeral replicas individually after reading the envelope.
export const CloudApiModelCandidatesSchema = v.object({
  model_attestations: v.optional(v.array(v.unknown()), []),
});

export const CloudApiGatewayAttestationResponseSchema = objectSchema({
  gateway_attestation: CloudApiGatewayAttestationSchema,
  ohttp_attestation: OptionalOhttpAttestationSchema,
});
