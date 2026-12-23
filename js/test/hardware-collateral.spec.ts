import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Quote } from '@phala/dcap-qvl';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
  createDefaultAmdCpuVerifier,
  createDefaultIntelCpuVerifier,
  fetchGatewayCollateral,
  fetchModelCollateral,
  verifyModelAttestation,
} from '../src/browser';
import { prepareDstack } from '../src/attestation/dstack';
import { localAmdCpuVerifier } from '../src/hardware/amd';
import { localQuoteVerifier } from '../src/hardware/intel';
import { localGpuVerifier } from '../src/hardware/nvidia';
import { createModelAttestation, nonce } from './fixtures';

const fixture = (file: string) =>
  readFileSync(resolve(__dirname, '../..', file));
const quote = fixture('test-fixtures/dcap/tdx_quote');
const intelQuote = quote.toString('hex');
const clientBinding = { nonce };
const gateway = {
  attestation: {
    ...createModelAttestation({ intelQuote }),
    reportedQuoteData: '00'.repeat(64),
  },
  clientBinding,
};
const manager = {
  nonce,
  intelQuote,
  actions: [],
  actionsHash: '',
  eventLog: [],
};
const sample: Record<string, string> = JSON.parse(
  fixture('test-fixtures/dcap/tdx_quote_collateral.json').toString(),
);
const tcbBody = `{ "tcbInfo": ${sample.tcb_info}, "signature":"${sample.tcb_info_signature}" }\n`;
const qeBody = `{"enclaveIdentity":${sample.qe_identity},"signature":"${sample.qe_identity_signature}"}`;

function pcs(url: string) {
  if (url.includes('/pckcrl?'))
    return new Response(new Uint8Array(Buffer.from(sample.pck_crl, 'hex')), {
      headers: {
        'SGX-PCK-CRL-Issuer-Chain': encodeURIComponent(
          sample.pck_crl_issuer_chain,
        ),
      },
    });
  if (url.includes('/tcb?'))
    return new Response(tcbBody, {
      headers: {
        'TCB-Info-Issuer-Chain': encodeURIComponent(
          sample.tcb_info_issuer_chain,
        ),
        'set-cookie': 'discard',
      },
    });
  if (url.includes('/qe/identity?'))
    return new Response(qeBody, {
      headers: {
        'SGX-Enclave-Identity-Issuer-Chain': encodeURIComponent(
          sample.qe_identity_issuer_chain,
        ),
      },
    });
  if (url.endsWith('/rootcacrl')) return new Response(sample.root_ca_crl);
  if (url.endsWith('/IntelSGXRootCA.der'))
    return new Response(new Uint8Array(Buffer.from(sample.root_ca_crl, 'hex')));
  throw new Error('unexpected request');
}

const unavailable = () =>
  new Response(null, { status: 503, headers: { 'Retry-After': '0' } });

afterEach(() => jest.restoreAllMocks());

test.each([204, 206])(
  'rejects HTTP %i before using or retrying PCS or KDS material',
  async (status) => {
    const http = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(
        async () => new Response(status === 206 ? 'partial' : null, { status }),
      );
    const rejected = {
      failure: { code: 'quote.collateral_unavailable', retryable: true },
    };
    await expect(fetchGatewayCollateral(gateway)).rejects.toMatchObject(
      rejected,
    );
    expect(http).toHaveBeenCalledTimes(1);
    expect(String(http.mock.calls[0][0])).toContain('/pckcrl?');
    const attestation = createModelAttestation({
      dstackAttestation: fixture(
        'test-fixtures/turin-with-chain.scale',
      ).toString('hex'),
    });
    await expect(
      fetchModelCollateral({ attestation, clientBinding }),
    ).rejects.toMatchObject(rejected);
    expect(http).toHaveBeenCalledTimes(2);
    expect(String(http.mock.calls[1][0])).toContain('/vcek/v1/Turin/crl');
  },
);

test('archives fresh PCS responses independently of online verifiers and verifies them offline', async () => {
  const clock = jest.spyOn(Date, 'now').mockReturnValue(Date.UTC(2025, 6, 1));
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => pcs(String(url)));
  const first = await fetchGatewayCollateral(gateway);
  expect(http).toHaveBeenCalledTimes(4);
  expect(http.mock.calls.at(-1)?.[0]).toBe(
    'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der',
  );
  expect(
    http.mock.calls.every(
      ([, init]) => init?.credentials === 'omit' && init?.redirect === 'error',
    ),
  ).toBe(true);
  if (first.cpu.kind !== 'intel') throw new Error('expected Intel');
  expect(first.cpu.collateral.tcbInfo).toEqual({
    body: new TextEncoder().encode(tcbBody),
    headers: {
      'tcb-info-issuer-chain': encodeURIComponent(sample.tcb_info_issuer_chain),
    },
  });
  expect(first.cpu.collateral.pckCertificate).toBeUndefined();
  const verify = createDefaultIntelCpuVerifier();
  await expect(verify(intelQuote)).resolves.toMatchObject({
    tcbStatus: 'UpToDate',
  });
  expect(http).toHaveBeenCalledTimes(8);
  for (const [, init] of http.mock.calls) expect(init?.cache).toBe('no-store');
  const archived = await fetchGatewayCollateral(gateway);
  expect(http).toHaveBeenCalledTimes(12);
  http.mockRejectedValue(new Error('offline'));
  if (archived.cpu.kind !== 'intel') throw new Error('expected Intel');
  archived.cpu.collateral.tcbInfo.body.fill(0);
  await expect(
    localQuoteVerifier(archived.cpu)(intelQuote),
  ).rejects.toMatchObject({
    failure: { code: 'input.invalid' },
  });
  await expect(verify(intelQuote)).resolves.toMatchObject({
    tcbStatus: 'UpToDate',
  });
  const local = localQuoteVerifier(structuredClone(first.cpu));
  await expect(local(intelQuote)).resolves.toMatchObject({
    tcbStatus: 'UpToDate',
  });
  clock.mockReturnValue(Date.UTC(2027, 0, 1));
  await expect(local(intelQuote)).rejects.toMatchObject({
    failure: { code: 'quote.verification_failed' },
  });
  expect(http).toHaveBeenCalledTimes(12);
});

test('retries only the failed PCS download and falls back for a missing root CRL', async () => {
  const requests: string[] = [];
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    const path = new URL(String(url)).pathname;
    const first = !requests.includes(path);
    requests.push(path);
    if (first && path.endsWith('/tcb')) return unavailable();
    if (path.endsWith('/rootcacrl')) return new Response(null, { status: 404 });
    return pcs(String(url));
  });
  await fetchGatewayCollateral(gateway, { pccsUrl: 'https://example.test' });
  expect(requests).toEqual([
    '/sgx/certification/v4/pckcrl',
    '/tdx/certification/v4/tcb',
    '/tdx/certification/v4/tcb',
    '/tdx/certification/v4/qe/identity',
    '/sgx/certification/v4/rootcacrl',
    '/IntelSGXRootCA.der',
  ]);
});

test('encrypted PPID fetches a PCK certificate and checks its selected TCB', async () => {
  const encrypted = fixture('test-fixtures/tdx-quote-encrypted-ppid');
  const input = {
    ...gateway,
    attestation: {
      ...gateway.attestation,
      intelQuote: encrypted.toString('hex'),
    },
  };
  const chain = Buffer.from(Quote.parse(quote).rawCertChain()).toString();
  const split = chain.indexOf('-----BEGIN CERTIFICATE-----', 1);
  const leaf = chain.slice(0, split);
  let level = '000102030405060708090a0b0c0d0e0f1234';
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => {
      if (!String(url).includes('/pckcert?')) return pcs(String(url));
      return new Response(leaf, {
        headers: {
          'SGX-PCK-Certificate-Issuer-Chain': encodeURIComponent(
            chain.slice(split),
          ),
          'SGX-TCBm': level,
        },
      });
    });
  const sources = {
    pccsUrl: 'https://example.test/intel/sgx/certification/v4/',
    get kdsUrl(): never {
      throw new Error('Unexpected AMD collateral lookup');
    },
  };
  const { cpu } = await fetchGatewayCollateral(input, sources);
  expect(http).toHaveBeenCalledTimes(5);
  const pck = new URL(String(http.mock.calls[0][0]));
  expect(pck.pathname).toBe('/intel/sgx/certification/v4/pckcert');
  expect(pck.searchParams.get('encrypted_ppid')).toHaveLength(768);
  expect(pck.searchParams.get('cpusvn')).toBe(level.slice(0, 32).toUpperCase());
  expect(pck.searchParams.get('pcesvn')).toBe('1234');
  expect(cpu).toMatchObject({
    kind: 'intel',
    collateral: {
      pckCertificate: {
        body: new TextEncoder().encode(leaf),
        headers: { 'sgx-tcbm': level },
      },
    },
  });
  // Only the Manager quote needs a separate PCK certificate.
  const attestation = createModelAttestation({
    intelQuote,
    composeManagerAttestation: {
      ...manager,
      intelQuote: input.attestation.intelQuote,
    },
  });
  const model = await fetchModelCollateral(
    { attestation, clientBinding },
    sources,
  );
  expect(model.cpu.collateral).not.toHaveProperty('pckCertificate');
  expect(model.composeManager).toEqual(cpu);

  // The synthetic lookup fixture must still fail quote authentication.
  await expect(
    localQuoteVerifier(cpu)(input.attestation.intelQuote),
  ).rejects.toMatchObject({
    failure: { code: 'quote.verification_failed' },
  });
  http.mockClear();
  level = 'ff'.repeat(18);
  await expect(fetchGatewayCollateral(input, sources)).rejects.toMatchObject({
    cause: { message: 'SGX-TCBm does not match the quote' },
  });
  expect(http).toHaveBeenCalledTimes(1);
});

test.each([true, false])(
  'SNP materials include only missing certificates (embedded=%s)',
  async (embedded) => {
    jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
    const dstackAttestation = fixture(
      embedded
        ? 'test-fixtures/turin-with-chain.scale'
        : 'test-fixtures/turin.scale',
    ).toString('hex');
    const http = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (url) => {
        const path = String(url);
        if (!path.startsWith('/test/kds/vcek/v1/Turin/'))
          throw new Error('unexpected URL');
        const file = path.endsWith('/crl')
          ? 'turin.crl'
          : path.endsWith('/cert_chain')
            ? 'turin-ask.der'
            : 'turin-vcek.pem';
        return new Response(new Uint8Array(fixture(`test-fixtures/${file}`)));
      });
    const input = {
      attestation: createModelAttestation({ dstackAttestation }),
      clientBinding,
    };
    const proof = await prepareDstack(dstackAttestation);
    if (proof.kind !== 'sev-snp') throw new Error('expected SNP');
    const evidence = {
      report: Buffer.from(proof.report, 'hex'),
      certChain: proof.cert_chain.map((cert) => Buffer.from(cert, 'hex')),
    };
    const sources = { kdsUrl: '/test/kds/' };
    await createDefaultAmdCpuVerifier(sources)(evidence);
    http.mockClear();
    const { cpu } = await fetchModelCollateral(input, sources);
    expect(http).toHaveBeenCalledTimes(embedded ? 1 : 3);
    if (cpu.kind !== 'amd') throw new Error('expected AMD');
    expect(Object.keys(cpu.collateral).sort()).toEqual(
      embedded ? ['crl'] : ['chain', 'crl', 'vcek'],
    );
    http.mockRejectedValue(new Error('offline'));
    await expect(
      localAmdCpuVerifier(structuredClone(cpu))(evidence),
    ).resolves.toHaveProperty('reportData');
    expect(http).toHaveBeenCalledTimes(embedded ? 1 : 3);
  },
);

test('prepares Manager separately and propagates its download failure', async () => {
  const attestation = createModelAttestation({
    dstackAttestation: fixture('test-fixtures/turin-with-chain.scale').toString(
      'hex',
    ),
    composeManagerAttestation: manager,
  });
  const sources = {
    kdsUrl: 'https://kds.example',
    pccsUrl: 'https://pcs.example',
  };
  const crlUrl = `${sources.kdsUrl}/vcek/v1/Turin/crl`;
  const crl = new Uint8Array(fixture('test-fixtures/turin.crl'));
  let failManager = false;
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => {
      if (String(url) === crlUrl) return new Response(crl);
      return failManager ? unavailable() : pcs(String(url));
    });
  const input = { attestation, clientBinding };
  await expect(fetchModelCollateral(input, sources)).resolves.toMatchObject({
    cpu: { kind: 'amd' },
    composeManager: { kind: 'intel' },
  });
  failManager = true;
  http.mockClear();
  await expect(fetchModelCollateral(input, sources)).rejects.toMatchObject({
    failure: { code: 'quote.collateral_unavailable', retryable: true },
  });
  const pck = `${sources.pccsUrl}/sgx/certification/v4/pckcrl`;
  const calls = http.mock.calls.map(([url]) => String(url).split('?')[0]);
  expect(calls.sort()).toEqual([crlUrl, pck, pck, pck]);
});

test('rejects a mismatched report, Manager or GPU nonce before any vendor request', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('offline'));
  const wrong = 'ff'.repeat(32);
  await expect(
    fetchGatewayCollateral({ ...gateway, clientBinding: { nonce: wrong } }),
  ).rejects.toMatchObject({
    failure: { code: 'binding.nonce_mismatch' },
  });
  for (const fields of [
    { nonce: wrong },
    { composeManagerAttestation: { ...manager, nonce: wrong } },
    { nvidiaPayload: JSON.stringify({ nonce: wrong }) },
  ]) {
    const attestation = createModelAttestation({
      intelQuote,
      nvidiaPayload: JSON.stringify({ nonce }),
      ...fields,
    });
    await expect(
      fetchModelCollateral({ attestation, clientBinding }),
    ).rejects.toMatchObject({
      failure: { code: 'binding.nonce_mismatch' },
    });
  }
  expect(http).not.toHaveBeenCalled();
});

test('rotates JWKS without resubmitting evidence and keeps the matching payload and JWT', async () => {
  const { privateKey, publicKey } = await generateKeyPair('ES384');
  const key = { ...(await exportJWK(publicKey)), kid: 'new' };
  const jwt = await new SignJWT({
    eat_nonce: nonce,
    'x-nvidia-overall-att-result': true,
  })
    .setProtectedHeader({ alg: 'ES384', kid: key.kid })
    .setIssuer('https://nras.attestation.nvidia.com')
    .setIssuedAt()
    .setNotBefore('0s')
    .setExpirationTime('5m')
    .sign(privateKey);
  const nvidiaPayload = `{ "nonce": "${nonce}" }\n`;
  const sources = {
    pccsUrl: '/model/pcs',
    nrasUrl: '/model/nras?v=3',
    jwksUrl: '/model/keys?v=1',
  };
  let gets = 0;
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => {
      if (url === sources.nrasUrl) return Response.json([['JWT', jwt]]);
      if (url === sources.jwksUrl)
        return Response.json({
          keys: [++gets === 1 ? { ...key, kid: 'old' } : key],
        });
      return pcs(String(url));
    });
  const attestation = createModelAttestation({
    dstackAttestation: fixture('test-fixtures/tdx-quote.scale').toString('hex'),
    nvidiaPayload,
  });
  const { gpu } = await fetchModelCollateral(
    { attestation, clientBinding },
    sources,
  );
  expect(gets).toBe(2);
  expect(http.mock.calls.filter(([url]) => url === sources.nrasUrl)).toEqual([
    [
      sources.nrasUrl,
      expect.objectContaining({
        method: 'POST',
        body: nvidiaPayload,
        credentials: 'omit',
      }),
    ],
  ]);
  expect(gpu).toEqual({
    kind: 'nvidia',
    requestPayload: nvidiaPayload,
    attestationJwt: jwt,
    trustedJwks: { keys: [key] },
  });
  await fetchModelCollateral({ attestation, clientBinding }, sources);
  expect(gets).toBe(3);
  http.mockClear().mockRejectedValue(new Error('offline'));
  const verify = localGpuVerifier(structuredClone(gpu));
  await expect(verify(nvidiaPayload)).resolves.toBeUndefined();
  await expect(verify(nvidiaPayload.trim())).rejects.toMatchObject({
    failure: { code: 'input.invalid' },
  });
  expect(http).not.toHaveBeenCalled();
});

test('does not submit GPU evidence when CPU verification rejects', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  const cause = new Error('CPU rejected');
  await expect(
    verifyModelAttestation({
      attestation: createModelAttestation({
        nvidiaPayload: JSON.stringify({ nonce }),
      }),
      clientBinding,
      verifiers: {
        cpu: {
          intel: async () => {
            throw cause;
          },
        },
      },
    }),
  ).rejects.toMatchObject({
    failure: { code: 'quote.verification_failed' },
    cause,
  });
  expect(http).not.toHaveBeenCalled();
});
