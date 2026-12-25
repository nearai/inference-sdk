import * as v from 'valibot';
import { classicalAlgorithms, pqAlgorithms } from '../utils/algorithms';

const SigningAlgoValues = [...classicalAlgorithms, ...pqAlgorithms] as const;
export const SigningAlgoSchema = v.picklist(SigningAlgoValues);

export function isNonArrayObject(
  value: unknown,
): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export const NonArrayObjectSchema =
  v.custom<Record<string, unknown>>(isNonArrayObject);

export function objectSchema<TEntries extends v.ObjectEntries>(
  entries: TEntries,
) {
  return v.pipe(NonArrayObjectSchema, v.object(entries));
}

export function looseObjectSchema<TEntries extends v.ObjectEntries>(
  entries: TEntries,
) {
  return v.pipe(NonArrayObjectSchema, v.looseObject(entries));
}
