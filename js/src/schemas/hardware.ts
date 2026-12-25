import * as v from 'valibot';
import { looseObjectSchema, objectSchema } from './shared';

const TcbStatusValues = [
  'UpToDate',
  'SWHardeningNeeded',
  'ConfigurationNeeded',
  'ConfigurationAndSWHardeningNeeded',
  'OutOfDate',
  'OutOfDateConfigurationNeeded',
  'TDRelaunchAdvised',
  'TDRelaunchAdvisedConfigurationNeeded',
  'Revoked',
  'Unknown',
] as const;

export const TcbStatusSchema = v.picklist(TcbStatusValues);

const Uint8ArraySchema = v.instance(Uint8Array);
export const TdxQuoteVerificationResultSchema = objectSchema({
  tcbStatus: TcbStatusSchema,
  advisoryIds: v.pipe(v.array(v.string()), v.readonly()),
  debugEnabled: v.boolean(),
  reportData: Uint8ArraySchema,
  mrConfigId: Uint8ArraySchema,
  rtMr3: Uint8ArraySchema,
  bootMeasurements: v.optional(
    objectSchema({
      mrTd: Uint8ArraySchema,
      rtMr0: Uint8ArraySchema,
      rtMr1: Uint8ArraySchema,
      rtMr2: Uint8ArraySchema,
    }),
  ),
});

const U32Schema = v.pipe(
  v.number(),
  v.integer(),
  v.minValue(0),
  v.maxValue(0xffffffff),
);

export const DstackEventLogEntrySchema = looseObjectSchema({
  digest: v.string(),
  imr: U32Schema,
  event_type: v.optional(U32Schema, 0),
  event: v.optional(v.string(), ''),
  event_payload: v.optional(v.string(), ''),
});

export const DstackEventLogSchema = v.array(DstackEventLogEntrySchema);

export const SerializedDstackEventLogSchema = v.pipe(
  v.string(),
  v.parseJson(),
  DstackEventLogSchema,
);

export const NvidiaPayloadNonceSchema = looseObjectSchema({
  nonce: v.string(),
});

// NRAS returns a list whose first entry carries the overall-attestation JWT.
// Both levels tolerate extra values because only that first JWT is part of the
// NRAS contract consumed by the SDK.
const NrasJwtEntrySchema = v.looseTuple([v.literal('JWT'), v.string()]);

export const NrasResponseSchema = v.tupleWithRest(
  [NrasJwtEntrySchema],
  v.unknown(),
);

export const NrasOverallAttestationJwtClaimsSchema = looseObjectSchema({
  'x-nvidia-overall-att-result': v.boolean(),
  eat_nonce: v.pipe(v.string(), v.regex(/^[0-9a-fA-F]{64}$/)),
  exp: v.pipe(v.number(), v.integer()),
  nbf: v.pipe(v.number(), v.integer()),
  iat: v.pipe(v.number(), v.integer()),
});

export const NvidiaJwksSchema = v.object({
  keys: v.array(
    looseObjectSchema({ kty: v.string(), kid: v.optional(v.string()) }),
  ),
});
