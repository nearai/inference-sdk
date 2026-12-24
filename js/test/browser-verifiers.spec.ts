import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { nonce } from './fixtures';

const quote = readFileSync(
  join(__dirname, '../../go/internal/dcap/testdata/tdx_quote'),
).toString('hex');

test.each(['window', 'worker'])(
  'uses only the selected attestation endpoints when requests fail in a %s',
  async (context) => {
    const scope: { self?: unknown; window?: unknown } = globalThis;
    scope.self = globalThis;
    if (context === 'window') scope.window = globalThis;
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new TypeError('Failed to fetch'));
    try {
      await jest.isolateModulesAsync(async () => {
        const {
          createDefaultIntelCpuVerifier,
          createDefaultNvidiaGpuVerifier,
        } = await import('../src');
        const proxy = {
          pccsUrl: '/proxy/pccs',
          nrasUrl: '/proxy/nras',
          jwksUrl: '/proxy/jwks',
        };
        for (const options of [undefined, proxy]) {
          fetch.mockClear();
          const intel = createDefaultIntelCpuVerifier(options);
          const nvidia = createDefaultNvidiaGpuVerifier(options);
          await expect(intel(quote)).rejects.toMatchObject({
            failure: { code: 'quote.collateral_unavailable' },
          });
          await expect(nvidia(JSON.stringify({ nonce }))).rejects.toThrow();

          const pccs =
            options?.pccsUrl ?? 'https://api.trustedservices.intel.com';
          const nras =
            options?.nrasUrl ??
            'https://nras.attestation.nvidia.com/v3/attest/gpu';
          const jwks =
            options?.jwksUrl ??
            'https://nras.attestation.nvidia.com/.well-known/jwks.json';
          const urls = fetch.mock.calls.map(([url]) => String(url));
          expect(urls).toHaveLength(3);
          expect(urls).toEqual(
            expect.arrayContaining([
              expect.stringContaining(`${pccs}/sgx/certification/v4/pckcrl?`),
              nras,
              jwks,
            ]),
          );
        }
      });
    } finally {
      fetch.mockRestore();
      delete scope.window;
      delete scope.self;
    }
  },
);
