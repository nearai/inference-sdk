import * as v from 'valibot';
import {
  isNonArrayObject,
  looseObjectSchema,
  NonArrayObjectSchema,
  objectSchema,
  SigningAlgoSchema,
} from './shared';

const CompletionSignatureKindValues = ['provider_tee', 'gateway'] as const;
export const CompletionRequestModelSchema = looseObjectSchema({
  model: v.pipe(v.string(), v.minLength(1)),
});

export const CompletionResponseIdSchema = objectSchema({
  id: v.pipe(v.string(), v.minLength(1)),
});

// Only the model is needed to select a verified session. Each protocol
// interprets its own request fields.
export const InferenceRequestSchema = v.custom<
  Record<string, unknown> & { model: string }
>(
  (value) =>
    isNonArrayObject(value) &&
    typeof value.model === 'string' &&
    value.model.length > 0,
);

// The server can add valid OpenAI-compatible fields faster than the SDK can
// learn to transform them. These schemas only establish that a response/event
// is a JSON object; the E2EE transformer selectively decrypts documented
// fields and preserves everything else.
export const SecureChatCompletionResponseSchema = NonArrayObjectSchema;

export const SecureChatCompletionStreamChunkSchema = NonArrayObjectSchema;

const CompletionSignatureFieldNames = [
  'text',
  'signature',
  'signing_address',
  'signing_algo',
  'signature_kind',
] as const;

export const CloudApiUnavailableSignatureResponseSchema = v.pipe(
  looseObjectSchema({
    error_code: v.string(),
    message: v.string(),
  }),
  // Do not classify a response that contains completion-signature fields as
  // unavailable. The signature schema gets first chance to decode it.
  v.check((value) => withoutSignatureFields(value)),
);

function withoutSignatureFields(value: Record<string, unknown>) {
  return CompletionSignatureFieldNames.every(
    (field) => value[field] === undefined,
  );
}

const PendingSignatureSchema = v.pipe(
  looseObjectSchema({ status: v.literal('unavailable') }),
  v.check((value) => withoutSignatureFields(value)),
  v.transform(() => ({
    error_code: 'receipt_unavailable',
    message: 'Receipt unavailable',
  })),
);

export const CloudApiCompletionSignatureResponseSchema = objectSchema({
  text: v.string(),
  signature: v.string(),
  signing_address: v.string(),
  signing_algo: SigningAlgoSchema,
  signature_kind: v.picklist(CompletionSignatureKindValues),
});

export const CloudApiCompletionSignatureResultSchema = v.union([
  CloudApiCompletionSignatureResponseSchema,
  CloudApiUnavailableSignatureResponseSchema,
  PendingSignatureSchema,
]);
