import cases from '../../test-fixtures/sse-records.json';
import {
  getSseEvent,
  getSseRecordData,
  takeCompleteSseRecords,
} from '../src/utils/sse';

test('every byte split preserves SSE records and UTF-8', () => {
  const expected = cases.map((c) => c.wire);
  const wire = Buffer.from(expected.join(''));
  for (let split = 0; split <= wire.length; split++) {
    const decoder = new TextDecoder();
    const first = takeCompleteSseRecords(
      decoder.decode(wire.subarray(0, split), { stream: true }),
    );
    const last = takeCompleteSseRecords(
      first.pending + decoder.decode(wire.subarray(split)),
      true,
    );
    const records = [...first.records, ...last.records].map(
      (r) => r.value + r.separator,
    );
    if (last.pending) records.push(last.pending);
    expect(records).toEqual(expected);
  }
});

test.each(cases)('SSE fields: $name', ({ wire, event, data }) => {
  expect(getSseEvent(wire) ?? null).toBe(event);
  expect(getSseRecordData(wire)).toBe(data);
});
