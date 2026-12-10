import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Buffer } from 'node:buffer';
import { localQuoteVerifier } from '../src/utils/intel';
import {
  verifyModelAttestationLocal,
  type CpuVerificationMaterials,
} from '../src';
import { createModelAttestation, nonce } from './fixtures';

const fixture = join(__dirname, '../../go/internal/dcap/testdata');
const quote = readFileSync(join(fixture, 'tdx_quote')).toString('hex');
const sample: Record<string, string> = JSON.parse(
  readFileSync(join(fixture, 'tdx_quote_collateral.json'), 'utf8'),
);
function response(body: string | Buffer, name: string, chain: string) {
  return {
    body: Buffer.from(body),
    headers: { [name]: encodeURIComponent(sample[chain]) },
  };
}
const cpu: CpuVerificationMaterials = {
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

test('verifies the signed TDX fixture at issuance and rejects expired collateral without fetching', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  const clock = jest.spyOn(Date, 'now').mockReturnValue(Date.UTC(2025, 6, 1));
  const verify = localQuoteVerifier(cpu);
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

test('requires a manager report when manager collateral is supplied', async () => {
  await expect(
    verifyModelAttestationLocal({
      attestation: createModelAttestation(),
      clientBinding: { nonce },
      materials: { cpu, composeManager: cpu },
    }),
  ).rejects.toMatchObject({ failure: { code: 'input.invalid' } });
});
