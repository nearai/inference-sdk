export function describeExpected(expected: string | null): string {
  if (expected === 'Object' || expected === 'Array')
    return expected.toLowerCase();
  return expected ?? 'valid input';
}

// Report the input's shape without including its contents in errors.
export function describeValue(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}
