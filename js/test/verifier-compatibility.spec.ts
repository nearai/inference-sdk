import { Buffer } from 'node:buffer';
import {
  createGpuEvidenceVerifier,
  createDefaultIntelCpuVerifier,
  createDefaultNvidiaGpuVerifier,
  createTdxQuoteVerifier,
  type GpuEvidenceVerifier,
  type TdxQuoteVerifier,
  verifyGatewayAttestation,
  verifyModelAttestation,
} from '../src';
import { createModelAttestation, createModelQuote, nonce } from './fixtures';

test('legacy verifier factories alias the vendor factories', () => {
  expect(createTdxQuoteVerifier).toBe(createDefaultIntelCpuVerifier);
  expect(createGpuEvidenceVerifier).toBe(createDefaultNvidiaGpuVerifier);
});

test('Gateway falls back to tdxQuote when cpu.intel is unset', async () => {
  const quote = createModelQuote();
  const result = await verifyGatewayAttestation({
    attestation: {
      ...createModelAttestation(),
      reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
    },
    clientBinding: { nonce },
    verifiers: { cpu: {}, tdxQuote: () => quote },
  });
  expect(result.tlsBinding).toEqual({ kind: 'none' });
});

test.each([
  [false, false],
  [true, false],
  [false, true],
  [true, true],
])(
  'resolves CPU and GPU callbacks independently (intel=%s, nvidia=%s)',
  async (intel, nvidia) => {
    const quote: TdxQuoteVerifier = () => createModelQuote();
    const payload: GpuEvidenceVerifier = () => undefined;
    const tdxQuote = jest.fn(quote);
    const gpuEvidence = jest.fn(payload);
    const cpu = jest.fn(quote);
    const gpu = jest.fn(payload);
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        nvidiaPayload: JSON.stringify({ nonce }),
      }),
      clientBinding: { nonce },
      policy: { gpuEvidence: 'required' },
      verifiers: {
        tdxQuote,
        gpuEvidence,
        cpu: intel ? { intel: cpu } : undefined,
        gpu: nvidia ? { nvidia: gpu } : undefined,
      },
    });
    expect(result.gpuEvidence).toBe('verified');
    expect(cpu).toHaveBeenCalledTimes(intel ? 1 : 0);
    expect(tdxQuote).toHaveBeenCalledTimes(intel ? 0 : 1);
    expect(gpu).toHaveBeenCalledTimes(nvidia ? 1 : 0);
    expect(gpuEvidence).toHaveBeenCalledTimes(nvidia ? 0 : 1);
  },
);
