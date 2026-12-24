import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Quote, getCollateral, verify } from '@phala/dcap-qvl';
import { createDefaultIntelCpuVerifier } from '../src';
import { verifyTdxQuote } from '../src/core/dstack-attestation';
import { createModelQuote } from './fixtures';

jest.mock('@phala/dcap-qvl', () => ({
  Quote: { parse: jest.fn() },
  getCollateral: jest.fn(),
  verify: jest.fn(),
}));

describe('Intel quote verifier configuration', () => {
  const collateral = {} as Awaited<ReturnType<typeof getCollateral>>;
  const bootMeasurements = {
    mrTd: Buffer.alloc(48, 1),
    rtMr0: Buffer.alloc(48, 2),
    rtMr1: Buffer.alloc(48, 3),
    rtMr2: Buffer.alloc(48, 4),
  };
  let verifiedReport: ReturnType<typeof verify>;

  beforeEach(() => {
    jest.resetAllMocks();
    jest.mocked(Quote.parse).mockImplementation(
      (bytes) =>
        ({
          header: { teeType: 129 },
          rawCertChain: () => bytes.slice(0, 1),
        }) as unknown as Quote,
    );
    jest.mocked(getCollateral).mockResolvedValue(collateral);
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
      intelQuote: 'abcd',
      verifier: createDefaultIntelCpuVerifier(),
    };
    if (acceptedByDefault) {
      await expect(verifyTdxQuote(params)).resolves.toMatchObject({
        tcbStatus: status,
      });
    } else {
      await expect(verifyTdxQuote(params)).rejects.toMatchObject({
        failure: {
          code: 'policy.tcb_status_not_allowed',
          details: { actual: status },
        },
      });
    }
    await expect(
      verifyTdxQuote({ ...params, policy: { acceptedTcbStatuses: [status] } }),
    ).resolves.toMatchObject({ tcbStatus: status });
  });

  test('shares Intel collateral between implicit and explicit defaults in Node.js', async () => {
    const quote = await verifyTdxQuote({ intelQuote: '01cd' });
    await verifyTdxQuote({
      intelQuote: '01ef',
      verifier: createDefaultIntelCpuVerifier(),
    });

    const custom = jest.fn(() => createModelQuote());
    await verifyTdxQuote({ intelQuote: '01cd', verifier: custom });
    expect(custom).toHaveBeenCalledWith('01cd');
    expect(verify).toHaveBeenCalledTimes(2);
    expect(getCollateral).toHaveBeenCalledTimes(1);
    expect(getCollateral).toHaveBeenCalledWith(
      'https://api.trustedservices.intel.com',
      expect.any(Uint8Array),
    );
    expect(quote).toEqual(createModelQuote({ bootMeasurements }));
  });

  test.each(['?route=one', '#section', '?', '#'])(
    'rejects PCCS base suffix %s before fetching collateral',
    async (suffix) => {
      const verifyQuote = createDefaultIntelCpuVerifier({
        pccsUrl: 'https://proxy.example/pccs' + suffix,
      });
      await expect(verifyQuote('abcd')).rejects.toMatchObject({
        failure: {
          code: 'input.invalid',
          details: { field: 'pccsUrl', reason: 'invalid_url' },
        },
      });
      expect(getCollateral).not.toHaveBeenCalled();
    },
  );

  test('verifies collateral fetched through a configured PCCS proxy', async () => {
    const verifyQuote = createDefaultIntelCpuVerifier({
      pccsUrl: 'https://app.example.com/api/attestation/intel',
    });
    const quote = await verifyQuote('abcd');

    expect(getCollateral).toHaveBeenCalledWith(
      'https://app.example.com/api/attestation/intel',
      expect.any(Uint8Array),
    );
    expect(verify).toHaveBeenCalledWith(
      expect.any(Uint8Array),
      collateral,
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
      expect(getCollateral).toHaveBeenCalledTimes(1);
      await first('bb01');
      await second('aa01');
      jest.advanceTimersByTime(29999);
      await first('aa03');
      expect(getCollateral).toHaveBeenCalledTimes(3);
      jest.advanceTimersByTime(1);
      await first('aa04');
      expect(getCollateral).toHaveBeenCalledTimes(4);
      expect(verify).toHaveBeenCalledTimes(6);
    } finally {
      jest.useRealTimers();
    }
  });

  test('evicts a PCK CRL that expires before the cache TTL', async () => {
    const fixture = resolve(
      __dirname,
      '../../go/internal/dcap/testdata/tdx_quote',
    );
    const quote = readFileSync(fixture).toString('hex');
    const actual =
      jest.requireActual<typeof import('@phala/dcap-qvl')>('@phala/dcap-qvl');
    jest
      .mocked(getCollateral)
      .mockResolvedValue(
        JSON.parse(readFileSync(`${fixture}_collateral.json`, 'utf8')),
      );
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
        expect(getCollateral).toHaveBeenCalledTimes(count);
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
    expect(getCollateral).not.toHaveBeenCalled();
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
    await verifyQuote('abcd');
    expect(getCollateral).toHaveBeenCalledTimes(2);
  });
});
