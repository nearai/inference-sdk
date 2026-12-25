import * as v from 'valibot';
import {
  isNonArrayObject,
  looseObjectSchema,
  NonArrayObjectSchema,
} from './shared';

// System One permits arbitrary dictionary keys. Unlike v.record, parsing
// entries preserves names such as "constructor", "prototype", and "__proto__".
function dictionarySchema<TValue extends v.GenericSchema>(value: TValue) {
  return v.pipe(
    NonArrayObjectSchema,
    v.transform((input) => Object.entries(input)),
    v.array(v.tuple([v.string(), value])),
    v.transform((entries) => Object.fromEntries(entries)),
  );
}

const SystemOneContentSchema = v.custom<
  string | Record<string, unknown> | unknown[]
>(
  (value) =>
    typeof value === 'string' || (value !== null && typeof value === 'object'),
);

export function hasSystemOneDecisionFields(
  body: Record<string, unknown>,
): body is Record<string, unknown> & {
  questions: Record<string, { type: string }>;
} {
  if (
    !v.is(SystemOneContentSchema, body.state) ||
    !isNonArrayObject(body.questions)
  )
    return false;
  const questions = Object.values(body.questions);
  return (
    questions.length > 0 &&
    questions.every(
      (q) =>
        isNonArrayObject(q) &&
        typeof q.type === 'string' &&
        v.is(SystemOneContentSchema, q.instructions),
    )
  );
}

const ProbabilitySchema = v.pipe(v.number(), v.minValue(0), v.maxValue(1));
const ProbabilitiesSchema = dictionarySchema(ProbabilitySchema);
export const TokenCountSchema = v.pipe(v.number(), v.integer(), v.minValue(0));

const SystemOneResponseFields = {
  id: v.pipe(
    v.optional(v.nullable(v.string())),
    v.transform((value) => value ?? undefined),
  ),
  model: v.pipe(v.string(), v.minLength(1)),
  answers: dictionarySchema(
    v.variant('type', [
      v.looseObject({ type: v.literal('noul'), noul: ProbabilitySchema }),
      v.looseObject({
        type: v.literal('choice'),
        choice: v.string(),
        confidence: ProbabilitySchema,
        probabilities: ProbabilitiesSchema,
      }),
      v.looseObject({
        type: v.literal('score'),
        score: v.pipe(v.number(), v.finite()),
        confidence: ProbabilitySchema,
        probabilities: ProbabilitiesSchema,
        legend: dictionarySchema(SystemOneContentSchema),
      }),
      v.looseObject({
        type: v.literal('box'),
        box: v.looseObject({
          top: v.pipe(v.number(), v.finite()),
          bottom: v.pipe(v.number(), v.finite()),
          left: v.pipe(v.number(), v.finite()),
          right: v.pipe(v.number(), v.finite()),
        }),
        confidence: v.optional(v.nullable(v.pipe(v.number(), v.finite()))),
      }),
    ]),
  ),
};

export function systemOneResponseSchema<T extends v.GenericSchema>(tokens: T) {
  return looseObjectSchema({
    ...SystemOneResponseFields,
    usage: looseObjectSchema({ input_tokens: tokens, output_tokens: tokens }),
  });
}

export const SystemOneResponseSchema = systemOneResponseSchema(
  v.nullable(TokenCountSchema),
);
