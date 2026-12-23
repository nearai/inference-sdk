import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import dcap from '@phala/dcap-qvl';
import {
  type CpuCollateral,
  modelIntelQuote,
  parseIntelCollateralParams,
  parseModelCollateralParams,
  parseModelCpuCollateralParams,
  verifyGatewayAttestation,
  verifyModelAttestation,
} from '../src/browser';
import * as intel from '../src/hardware/intel';
import {
  createModelAttestation,
  createModelQuote,
  nonce,
  sha256,
} from './fixtures';

const fixture = join(__dirname, '../../test-fixtures/dcap');
const quote = readFileSync(join(fixture, 'tdx_quote')).toString('hex');
const manager = {
  intelQuote: quote,
  nonce,
  actions: [],
  actionsHash: sha256('[]').toString('hex'),
  eventLog: createModelAttestation().eventLog,
};
const sample: Record<string, string> = JSON.parse(
  readFileSync(join(fixture, 'tdx_quote_collateral.json'), 'utf8'),
);
function response(body: string | Buffer, name: string, chain: string) {
  return {
    body: Buffer.from(body),
    headers: { [name]: encodeURIComponent(sample[chain]) },
  };
}
const cpu: CpuCollateral = {
  kind: 'intel',
  collateral: {
    pckCrl: response(
      Buffer.from(sample.pck_crl, 'hex'),
      'sgx-pck-crl-issuer-chain',
      'pck_crl_issuer_chain',
    ),
    rootCaCrl: Buffer.from(sample.root_ca_crl),
    tcbInfo: response(
      '{"tcbInfo":' +
        sample.tcb_info +
        ',"signature":"' +
        sample.tcb_info_signature +
        '"}',
      'TCB-Info-Issuer-Chain',
      'tcb_info_issuer_chain',
    ),
    qeIdentity: response(
      '{"signature":"' +
        sample.qe_identity_signature +
        '","enclaveIdentity":' +
        sample.qe_identity +
        '}',
      'SGX-Enclave-Identity-Issuer-Chain',
      'qe_identity_issuer_chain',
    ),
  },
};
afterEach(() => jest.restoreAllMocks());

test('selects the model TDX quote for collateral lookup with or without an envelope', async () => {
  const report = createModelAttestation({ intelQuote: quote });
  expect(await modelIntelQuote(report)).toBe(quote);
  const intel = parseIntelCollateralParams(quote);
  expect(await parseModelCollateralParams(report)).toEqual({
    cpu: { kind: 'intel', ...intel },
  });
  const snp = {
    ...report,
    dstackAttestation: readFileSync(
      join(__dirname, '../../test-fixtures/turin-with-chain.scale'),
    ).toString('hex'),
    composeManagerAttestation: { ...manager },
  };
  const withManager = await parseModelCollateralParams(snp);
  snp.composeManagerAttestation.intelQuote = readFileSync(
    join(__dirname, '../../test-fixtures/tdx-quote-encrypted-ppid'),
  ).toString('hex');
  expect(await parseModelCpuCollateralParams(snp)).toEqual(withManager.cpu);
  await expect(parseModelCollateralParams(snp)).rejects.toThrow();
  expect(withManager).toEqual({
    cpu: { kind: 'amd', crlPath: '/vcek/v1/Turin/crl' },
    composeManager: intel,
  });
  const dstackAttestation = readFileSync(
    join(__dirname, '../../test-fixtures/tdx-quote.scale'),
  ).toString('hex');
  const embedded = { ...report, intelQuote: '', dstackAttestation };
  expect(await modelIntelQuote(embedded)).toBe(quote);
  expect(await parseModelCollateralParams(embedded)).toEqual({
    cpu: { kind: 'intel', ...intel },
  });
});

test('verifies the signed TDX fixture at issuance and rejects expired collateral without fetching', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  const clock = jest.spyOn(Date, 'now').mockReturnValue(Date.UTC(2025, 6, 1));
  const form = structuredClone(cpu);
  const { pckCrl, tcbInfo, qeIdentity } = form.collateral;
  for (const { headers } of [pckCrl, tcbInfo, qeIdentity]) {
    for (const name of Object.keys(headers)) {
      headers[name] = headers[name]
        .replaceAll('%20', '+')
        .replaceAll('%2B', '+');
    }
  }
  await expect(intel.localQuoteVerifier(form)(quote)).resolves.toMatchObject({
    tcbStatus: 'UpToDate',
  });
  const verify = intel.localQuoteVerifier(cpu);
  await expect(verify(quote)).resolves.toMatchObject({
    tcbStatus: 'UpToDate',
    debugEnabled: false,
  });
  clock.mockReturnValue(Date.UTC(2027, 0, 1));
  await expect(verify(quote)).rejects.toMatchObject({
    failure: { code: 'quote.verification_failed' },
  });
  expect(http).not.toHaveBeenCalled();
});

test('rejects conflicting or mismatched collateral without fetching', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  await expect(
    verifyModelAttestation({
      attestation: createModelAttestation(),
      clientBinding: { nonce },
      collateral: { cpu },
      verifiers: { cpu: { intel: intel.localQuoteVerifier(cpu) } },
    }),
  ).rejects.toMatchObject({ failure: { code: 'input.invalid' } });
  await expect(
    verifyModelAttestation({
      attestation: createModelAttestation(),
      clientBinding: { nonce },
      collateral: { cpu, composeManager: cpu },
    }),
  ).rejects.toMatchObject({
    failure: {
      code: 'input.invalid',
      details: { field: 'attestation.composeManagerAttestation' },
    },
  });
  await expect(
    verifyModelAttestation({
      attestation: createModelAttestation({
        dstackAttestation: readFileSync(
          join(__dirname, '../../test-fixtures/turin.scale'),
        ).toString('hex'),
      }),
      clientBinding: { nonce },
      collateral: { cpu },
    }),
  ).rejects.toMatchObject({
    failure: { code: 'input.invalid', details: { field: 'collateral.cpu' } },
  });
  expect(http).not.toHaveBeenCalled();
});

function mockModelReport() {
  // Keep collateral selection and decoding real while supplying model-bound claims.
  const { report } = dcap.Quote.parse(Buffer.from(quote, 'hex'));
  const tdx = report.asTd10();
  if (!tdx) throw new Error('Expected a TDX fixture');
  Object.assign(tdx, createModelQuote());
  jest
    .spyOn(dcap, 'verify')
    .mockReturnValue(
      new dcap.VerifiedReport('UpToDate', [], report, Buffer.alloc(0)),
    );
  return createModelAttestation({ intelQuote: quote });
}

test('rejects AMD collateral for Intel-only Gateway and Manager quotes offline', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('offline'));
  const amd: CpuCollateral = {
    kind: 'amd',
    collateral: {
      crl: readFileSync(join(__dirname, '../../test-fixtures/turin.crl')),
    },
  };
  const invalid = {
    failure: {
      code: 'input.invalid',
      details: { reason: 'invalid_collateral' },
    },
  };
  const clientBinding = { nonce };
  const model = mockModelReport();
  await expect(
    verifyGatewayAttestation({
      attestation: {
        ...model,
        reportedQuoteData: createModelQuote().reportData.toString('hex'),
      },
      clientBinding,
      collateral: { cpu: amd },
    }),
  ).rejects.toMatchObject(invalid);

  const attestation = { ...model, composeManagerAttestation: manager };
  const verified = await verifyModelAttestation({
    attestation,
    clientBinding,
    collateral: { cpu },
  });
  expect(verified.deployment.composeManager).toBeUndefined();
  await expect(
    verifyModelAttestation({
      attestation,
      clientBinding,
      collateral: { cpu, composeManager: amd },
    }),
  ).rejects.toMatchObject(invalid);
  expect(http).not.toHaveBeenCalled();
});

test('offline verification still enforces the GPU policy', async () => {
  await expect(
    verifyModelAttestation({
      attestation: mockModelReport(),
      clientBinding: { nonce },
      collateral: { cpu },
      policy: { gpuEvidence: 'required' },
    }),
  ).rejects.toMatchObject({
    failure: { code: 'policy.gpu_evidence_required' },
  });
});

test('local Gateway checks the PCK TCB before verifying the quote', async () => {
  const intelQuote = readFileSync(
    join(__dirname, '../../test-fixtures/tdx-quote-encrypted-ppid'),
  ).toString('hex');
  const attestation = {
    ...createModelAttestation({ intelQuote }),
    reportedQuoteData: '00'.repeat(64),
  };
  const matched = '000102030405060708090a0b0c0d0e0f1234';
  for (const level of [
    matched,
    `ff${matched.slice(2)}`,
    `${matched.slice(0, -2)}ff`,
    'xx',
    '00',
  ]) {
    const pckCertificate = {
      body: Buffer.from('leaf'),
      headers: {
        'SGX-PCK-Certificate-Issuer-Chain': 'issuer',
        'sgx-tcbm': level,
      },
    };
    await expect(
      verifyGatewayAttestation({
        attestation,
        clientBinding: { nonce },
        collateral: {
          cpu: {
            kind: 'intel',
            collateral: { ...cpu.collateral, pckCertificate },
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: level === matched ? 'quote.verification_failed' : 'input.invalid',
      },
    });
  }
});
