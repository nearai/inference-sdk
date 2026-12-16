import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
  type PQModelBinding,
  pqRequest,
  verifyPQGatewayBinding,
  verifyPQModelBinding,
  verifyPQReceipt,
} from '../src';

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

test('a rejected quote stops the request before inference', async () => {
  const signing = new Uint8Array(1952);
  const verifyQuote = jest.fn(async () => {
    throw new Error('quote policy rejected');
  });
  const fetch = jest.fn(async (input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : input);
    expect(url.searchParams.get('include_tls_fingerprint')).toBe('true');
    return Response.json({
      signing_algo: 'ml-dsa-65',
      model_name: cases[0].model,
      request_nonce: url.searchParams.get('nonce'),
      key_mode: 'ephemeral',
      signing_address: bytesToHex(sha512(signing)),
      signing_public_key: bytesToHex(signing),
      encryption_public_key: bytesToHex(new Uint8Array(1216)),
    });
  });

  await expect(
    pqRequest(
      {
        baseUrl: 'https://example.test',
        apiKey: '',
        algorithm: 'ml-dsa-65',
        tls: new Uint8Array(32),
        fetch,
        verifyQuote,
      },
      '/v1/embeddings',
      { model: cases[0].model },
    ),
  ).rejects.toThrow('quote policy rejected');

  expect(verifyQuote).toHaveBeenCalledTimes(1);
  expect(fetch).toHaveBeenCalledTimes(1);
});

for (const c of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-gateway.json'),
    'utf8',
  ),
)) {
  test('gateway receipt ' + c.algorithm, () => {
    const input = {
      algorithm: c.algorithm,
      nonce: hexToBytes(c.nonce),
      report: c.report,
      tls: c.tls ? hexToBytes(c.tls) : undefined,
      reportData: hexToBytes(c.report_data),
    };
    const key = verifyPQGatewayBinding(input);
    expect(() =>
      verifyPQGatewayBinding({ ...input, reportData: new Uint8Array(64) }),
    ).toThrow();
    const request = Uint8Array.of(1);
    const response = Uint8Array.of(2);
    key.verifyReceipt('id', request, response, c.receipt);
    expect(() =>
      key.verifyReceipt('id', response, request, c.receipt),
    ).toThrow();
    expect(() =>
      key.verifyReceipt('id', request, response, {
        ...c.receipt,
        signature_kind: 'provider_tee',
      }),
    ).toThrow();
    expect(() =>
      key.verifyReceipt('id', request, response, {
        ...c.receipt,
        signature: '00'.repeat(c.receipt.signature.length / 2),
      }),
    ).toThrow();
  });
}

for (const v of JSON.parse(
  readFileSync(
    resolve(__dirname, '../../test-fixtures/pq-interop.json'),
    'utf8',
  ),
)) {
  test('exact ML-DSA transcript ' + v.algorithm, () => {
    const record = {
      algorithm: v.algorithm,
      id: 'r.1',
      address: v.receipt.signing_address,
      text: v.receipt.text,
      publicKey: v.signing_key,
    };
    const hash = (text: string) =>
      bytesToHex(sha512(new TextEncoder().encode(text)));
    expect(JSON.parse(record.text).slice(-2)).toEqual([
      hash(v.request),
      hash(v.response),
    ]);
    verifyPQReceipt(record, v.receipt);
    expect(() =>
      verifyPQReceipt(record, { ...v.receipt, signature_kind: 'gateway' }),
    ).toThrow();
    expect(() =>
      verifyPQReceipt({ ...record, text: record.text + ' ' }, v.receipt),
    ).toThrow();
  });
}
