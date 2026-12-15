import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { hexToBytes } from '@noble/hashes/utils';
import { type PQModelBinding, verifyPQModelBinding } from '../src';

const cases = JSON.parse(
  readFileSync(resolve(__dirname, '../../test-fixtures/pq-v4.json'), 'utf8'),
);

for (const c of cases) {
  test(`PQ binding ${c.algorithm} TLS=${c.tls}`, () => {
    const input: PQModelBinding = {
      algorithm: c.algorithm,
      model: c.model,
      encryption: new Uint8Array(1216).fill(0x11),
      signing: new Uint8Array(c.signing_size).fill(0x22),
      nonce: new Uint8Array(32).fill(0x33),
      tls: c.tls ? new Uint8Array(32).fill(0x44) : undefined,
      reportData: hexToBytes(c.report_data),
    };
    expect(verifyPQModelBinding(input)).toBe(c.pin);
    for (const changed of [
      { nonce: new Uint8Array(32) },
      { signing: input.signing.slice(1) },
      { encryption: new Uint8Array(1216) },
      { model: 'other' },
      {
        algorithm: c.algorithm === 'ml-dsa-65' ? 'ml-dsa-87' : 'ml-dsa-65',
      } as const,
    ]) {
      expect(() => verifyPQModelBinding({ ...input, ...changed })).toThrow();
    }
  });
}
