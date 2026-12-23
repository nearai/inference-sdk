import cases from '../../test-fixtures/sse-records.json';
import { parseSseFields, sseRecordRanges } from '../src/utils/sse';

test('frames SSE records by byte offsets and retains the unterminated tail', () => {
  const expected = cases.map((c) => c.wire);
  const wire = Buffer.from(expected.join(''));
  const { records, pendingStart } = sseRecordRanges(wire);
  const complete = records.map(({ start, end }) =>
    wire.toString('utf8', start, end),
  );
  expect([...complete, wire.toString('utf8', pendingStart)]).toEqual(expected);
});

test.each(cases)('SSE fields: $name', ({ wire, event, data }) => {
  const fields = parseSseFields(wire);
  expect(fields.event ?? null).toBe(event);
  expect(fields.data ?? '').toBe(data);
});

test('distinguishes a keep-alive from an empty data field', () => {
  expect(parseSseFields(': ping\n\n').data).toBeUndefined();
  expect(parseSseFields('data:\n\n').data).toBe('');
});
