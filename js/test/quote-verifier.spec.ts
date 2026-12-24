import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Quote, verify } from '@phala/dcap-qvl';
import { downloadIntelCollateral } from '../src/hardware/intel-pcs';
import {
  createDefaultIntelCpuVerifier,
  InferenceClient,
  verifyModelAttestation,
} from '../src/browser';
import * as attestation from '../src/cloud-api/attestation';
import * as metadata from '../src/cloud-api/metadata';
import { createModelAttestation, createModelQuote, nonce } from './fixtures';

jest.mock('../src/hardware/intel-pcs');
jest.mock('@phala/dcap-qvl', () => ({
  Quote: { parse: jest.fn() },
  verify: jest.fn(),
}));

describe('Intel quote verifier configuration', () => {
  const collateral = { decoded: {} } as Awaited<
    ReturnType<typeof downloadIntelCollateral>
  >;
  const bootMeasurements = {
    mrTd: Buffer.alloc(48, 1),
    rtMr0: Buffer.alloc(48, 2),
    rtMr1: Buffer.alloc(48, 3),
    rtMr2: Buffer.alloc(48, 4),
  };
  let verifiedReport: ReturnType<typeof verify>;

  afterEach(() => jest.restoreAllMocks());

  beforeEach(() => {
    jest.resetAllMocks();
    jest.mocked(Quote.parse).mockImplementation(
      (bytes) =>
        ({
          header: { teeType: 129 },
          rawCertChain: () => bytes.slice(0, 1),
        }) as unknown as Quote,
    );
    jest.mocked(downloadIntelCollateral).mockResolvedValue(collateral);
    const quote = createModelQuote();
    verifiedReport = {
      status: quote.tcbStatus,
      advisory_ids: [...quote.advisoryIds],
      ppid: Buffer.alloc(0),
      report: {
        asTd10: () => ({
          ...bootMeasurements,
          reportData: quote.reportData,
          mrConfigId: quote.mrConfigId,
          rtMr3: quote.rtMr3,
          tdAttributes: new Uint8Array(8),
        }),
      },
    } as unknown as ReturnType<typeof verify>;
    jest.mocked(verify).mockReturnValue(verifiedReport);
  });

  test.each([
    ['TDRelaunchAdvised', true],
    ['TDRelaunchAdvisedConfigurationNeeded', false],
  ] as const)('applies TCB policy to %s', async (status, acceptedByDefault) => {
    jest.mocked(verify).mockReturnValue({ ...verifiedReport, status });
    const params = {
      attestation: createModelAttestation({ intelQuote: 'abcd' }),
      clientBinding: { nonce },
      verifiers: { cpu: { intel: createDefaultIntelCpuVerifier() } },
    };
    if (acceptedByDefault) {
      await expect(verifyModelAttestation(params)).resolves.toMatchObject({
        tcbStatus: status,
      });
    } else {
      await expect(verifyModelAttestation(params)).rejects.toMatchObject({
        failure: {
          code: 'policy.tcb_status_not_allowed',
          details: { actual: status },
        },
      });
    }
    await expect(
      verifyModelAttestation({
        ...params,
        policy: { acceptedTcbStatuses: [status] },
      }),
    ).resolves.toMatchObject({ tcbStatus: status });
  });

  test('keeps Intel collateral private to each bare call or explicit verifier', async () => {
    const clientBinding = { nonce };
    const attestation = createModelAttestation({ intelQuote: '01cd' });
    const result = await verifyModelAttestation({ attestation, clientBinding });
    expect(result.bootMeasurements).toEqual(bootMeasurements);
    await verifyModelAttestation({
      attestation: createModelAttestation({ intelQuote: '01ef' }),
      clientBinding,
    });
    const first = createDefaultIntelCpuVerifier();
    const second = createDefaultIntelCpuVerifier();
    const quote = await first('01cd');
    await second('01cd');
    await first('01ef');

    const custom = jest.fn(() => createModelQuote());
    await verifyModelAttestation({
      attestation,
      clientBinding,
      verifiers: { cpu: { intel: custom } },
    });
    expect(custom).toHaveBeenCalledWith('01cd');
    expect(verify).toHaveBeenCalledTimes(5);
    expect(downloadIntelCollateral).toHaveBeenCalledTimes(4);
    expect(downloadIntelCollateral).toHaveBeenCalledWith(
      'https://api.trustedservices.intel.com',
      expect.objectContaining({ header: { teeType: 129 } }),
    );
    expect(quote).toEqual(createModelQuote({ bootMeasurements }));
  });

  test('shares default Intel collateral across fresh Gateway and model reports only within one client', async () => {
    const reportedQuoteData = createModelQuote().reportData.toString('hex');
    const signingAddress = reportedQuoteData.slice(0, 64);
    const modelAttestation = createModelAttestation({
      signer: { signingAlgo: 'ed25519', signingAddress },
      signingPublicKey: signingAddress,
    });
    jest.spyOn(attestation, 'getGatewayAttestation').mockResolvedValue({
      attestation: { ...modelAttestation, reportedQuoteData },
      clientBinding: { nonce },
    });
    jest.spyOn(metadata, 'getModelAttestationCapabilities').mockResolvedValue({
      providerType: 'vllm',
      attestationSupported: true,
    });
    jest.spyOn(attestation, 'getModelAttestations').mockResolvedValue({
      attestations: [modelAttestation],
      clientBinding: { nonce },
    });
    const options = { attestationCacheTimeToLiveMs: 0 };
    const first = new InferenceClient(options);
    const second = new InferenceClient(options);
    await first.verifyDeployment('model');
    await first.verifyDeployment('model');
    expect(downloadIntelCollateral).toHaveBeenCalledTimes(1);
    await second.verifyDeployment('model');
    expect(downloadIntelCollateral).toHaveBeenCalledTimes(2);
    expect(verify).toHaveBeenCalledTimes(6);
  });

  test('shares Intel collateral within one model and Manager check but authenticates both quotes', async () => {
    const attestation = createModelAttestation({
      intelQuote: 'aa01',
      composeManagerAttestation: {
        intelQuote: 'aa02',
        nonce,
        eventLog: [],
        actions: [],
        actionsHash: '00'.repeat(32),
      },
    });
    await expect(
      verifyModelAttestation({ attestation, clientBinding: { nonce } }),
    ).rejects.toMatchObject({
      failure: { code: 'binding.compose_manager_actions_mismatch' },
    });
    expect(downloadIntelCollateral).toHaveBeenCalledTimes(1);
    expect(verify).toHaveBeenCalledTimes(2);
  });

  test.each(['?route=one', '#section', '?', '#'])(
    'rejects PCCS base suffix %s before fetching collateral',
    async (suffix) => {
      const verifyQuote = createDefaultIntelCpuVerifier({
        pccsUrl: `https://proxy.example/pccs${suffix}`,
      });
      await expect(verifyQuote('abcd')).rejects.toMatchObject({
        failure: {
          code: 'input.invalid',
          details: { field: 'pccsUrl', reason: 'invalid_url' },
        },
      });
      expect(downloadIntelCollateral).not.toHaveBeenCalled();
    },
  );

  test('verifies collateral fetched through a configured PCCS proxy', async () => {
    const verifyQuote = createDefaultIntelCpuVerifier({
      pccsUrl: 'https://app.example.com/api/attestation/intel',
    });
    const quote = await verifyQuote('abcd');

    expect(downloadIntelCollateral).toHaveBeenCalledWith(
      'https://app.example.com/api/attestation/intel',
      expect.objectContaining({ header: { teeType: 129 } }),
    );
    expect(verify).toHaveBeenCalledWith(
      expect.any(Uint8Array),
      collateral.decoded,
      expect.any(Number),
    );
    expect(quote).toEqual(createModelQuote({ bootMeasurements }));
  });

  test('reuses verified collateral only for the same PCCS and PCK chain', async () => {
    jest.useFakeTimers();
    try {
      const first = createDefaultIntelCpuVerifier({ pccsUrl: '/first' });
      const second = createDefaultIntelCpuVerifier({ pccsUrl: '/second' });
      await Promise.all([first('aa01'), first('aa02')]);
      expect(downloadIntelCollateral).toHaveBeenCalledTimes(1);
      await first('bb01');
      await second('aa01');
      jest.advanceTimersByTime(29999);
      await first('aa03');
      expect(downloadIntelCollateral).toHaveBeenCalledTimes(3);
      jest.advanceTimersByTime(1);
      await first('aa04');
      expect(downloadIntelCollateral).toHaveBeenCalledTimes(4);
      expect(verify).toHaveBeenCalledTimes(6);
    } finally {
      jest.useRealTimers();
    }
  });

  test('evicts a PCK CRL that expires before the cache TTL', async () => {
    const fixture = resolve(__dirname, '../../test-fixtures/dcap/tdx_quote');
    const quote = readFileSync(fixture).toString('hex');
    const actual =
      jest.requireActual<typeof import('@phala/dcap-qvl')>('@phala/dcap-qvl');
    jest.mocked(downloadIntelCollateral).mockResolvedValue({
      ...collateral,
      decoded: JSON.parse(readFileSync(`${fixture}_collateral.json`, 'utf8')),
    });
    jest.mocked(verify).mockImplementation(actual.verify);
    const check = createDefaultIntelCpuVerifier({ pccsUrl: '/expiry' });
    const nextUpdate = 1752919235;
    const now = jest
      .spyOn(Date, 'now')
      .mockReturnValue((nextUpdate - 1) * 1000);
    try {
      await check(quote);
      now.mockReturnValue((nextUpdate + 1) * 1000);
      for (const count of [1, 2]) {
        await expect(check(quote)).rejects.toMatchObject({
          failure: { code: 'quote.verification_failed' },
        });
        expect(downloadIntelCollateral).toHaveBeenCalledTimes(count);
      }
    } finally {
      now.mockRestore();
    }
  });

  test('rejects a bad quote before fetching collateral', async () => {
    jest.mocked(Quote.parse).mockImplementation(() => {
      throw new Error('Invalid quote');
    });
    const verifyQuote = createDefaultIntelCpuVerifier();

    await expect(verifyQuote('abcd')).rejects.toMatchObject({
      failure: {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
    });
    expect(downloadIntelCollateral).not.toHaveBeenCalled();
  });

  test('does not accept invalid collateral from a proxy', async () => {
    jest.mocked(verify).mockImplementationOnce(() => {
      throw new Error('Invalid collateral signature');
    });
    const verifyQuote = createDefaultIntelCpuVerifier({
      pccsUrl: '/api/attestation/intel',
    });

    await expect(verifyQuote('abcd')).rejects.toMatchObject({
      failure: {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
    });
    expect(downloadIntelCollateral).toHaveBeenCalledTimes(1);
    expect(verify).toHaveBeenCalledTimes(1);
    await verifyQuote('abcd');
    expect(downloadIntelCollateral).toHaveBeenCalledTimes(2);
  });
});
