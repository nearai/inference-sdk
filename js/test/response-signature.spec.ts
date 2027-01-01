import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { ethers } from 'ethers';
import pqVectors from '../../test-fixtures/pq-receipts.json';
import vectors from '../../test-fixtures/response-signatures.json';
import type { CompletionSignature } from '../src';
import {
  VerificationError,
  verifyGatewayAttestation,
  verifyGatewayResponse,
  verifyModelAttestation,
  verifyModelResponse,
} from '../src';
import {
  createGatewayTlsQuote,
  createModelAttestation,
  createModelQuote,
  nonce,
  tlsFingerprint,
} from './fixtures';

const requestBody = Buffer.from(vectors.request);
const responseBody = Buffer.from(vectors.response);
type ModelSignedTextParams = {
  model: string;
  request: Uint8Array;
  response: Uint8Array;
};

function hashBytes(value: Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function modelSignedText({
  model,
  request,
  response,
}: ModelSignedTextParams): string {
  return `${model}:${hashBytes(request)}:${hashBytes(response)}`;
}

function gatewayQuoteForSigner(signingAddress: string) {
  const signingAddressHex = signingAddress.startsWith('0x')
    ? signingAddress.slice(2)
    : signingAddress;
  const signerTlsBinding = createHash('sha256')
    .update(
      Buffer.concat([
        Buffer.from(signingAddressHex, 'hex'),
        Buffer.from(tlsFingerprint, 'hex'),
      ]),
    )
    .digest();
  return createGatewayTlsQuote({
    reportData: Buffer.concat([signerTlsBinding, Buffer.from(nonce, 'hex')]),
  });
}

function modelQuoteForSigner(signingAddress: string) {
  const signingAddressHex = signingAddress.startsWith('0x')
    ? signingAddress.slice(2)
    : signingAddress;
  const signerBinding = Buffer.alloc(32);
  Buffer.from(signingAddressHex, 'hex').copy(signerBinding);
  return createModelQuote({
    reportData: Buffer.concat([signerBinding, Buffer.from(nonce, 'hex')]),
  });
}

async function verifiedModelAttestation(
  signingAddress: string,
  signingAlgo: CompletionSignature['signer']['signingAlgo'] = 'ecdsa',
) {
  const quote = modelQuoteForSigner(signingAddress);
  return verifyModelAttestation({
    attestation: createModelAttestation({
      signer: { signingAlgo, signingAddress },
    }),
    clientBinding: { nonce },
    verifiers: { cpu: { intel: async () => quote } },
  });
}

async function verifiedGatewayAttestation(
  signingAddress: string,
  signingAlgo: CompletionSignature['signer']['signingAlgo'] = 'ed25519',
): Promise<Awaited<ReturnType<typeof verifyGatewayAttestation>>> {
  const quote = gatewayQuoteForSigner(signingAddress);
  return verifyGatewayAttestation({
    attestation: {
      ...createModelAttestation({
        signer: { signingAlgo, signingAddress },
      }),
      spkiFingerprint: tlsFingerprint,
      reportedQuoteData: Buffer.from(quote.reportData).toString('hex'),
    },
    clientBinding: { nonce, spkiFingerprint: tlsFingerprint },
    verifiers: { cpu: { intel: async () => quote } },
  });
}

describe('response signature verification', () => {
  test('rejects a model signature that names a different model', async () => {
    const wallet = new ethers.Wallet(
      '0x0123456789012345678901234567890123456789012345678901234567890123',
    );
    const aliasedRequestBody = Buffer.from('{"model":"alias"}');
    const signedText = modelSignedText({
      model: 'canonical-model',
      request: aliasedRequestBody,
      response: responseBody,
    });
    const signature: CompletionSignature = {
      kind: 'provider_tee',
      signedText,
      signature: await wallet.signMessage(signedText),
      signer: { signingAlgo: 'ecdsa', signingAddress: wallet.address },
    };
    const attestation = await verifiedModelAttestation(wallet.address);

    expect(() =>
      verifyModelResponse({
        requestBody: aliasedRequestBody,
        responseBody,
        signature,
        attestation,
      }),
    ).toThrow(
      expect.objectContaining({
        failure: {
          code: 'signature.payload_mismatch',
          details: { source: 'signed_payload', reason: 'text_mismatch' },
        },
      }),
    );
  });

  test.each(vectors.invalidModelRequests)(
    'rejects model request $request with $reason',
    async ({ request, reason }) => {
      const wallet = new ethers.Wallet(
        '0x0123456789012345678901234567890123456789012345678901234567890123',
      );
      const attestation = await verifiedModelAttestation(wallet.address);
      const signature: CompletionSignature = {
        kind: 'provider_tee',
        signedText: 'unused',
        signature: '00',
        signer: { signingAlgo: 'ecdsa', signingAddress: wallet.address },
      };

      expect(() =>
        verifyModelResponse({
          requestBody: Buffer.from(request),
          responseBody,
          signature,
          attestation,
        }),
      ).toThrow(
        expect.objectContaining({
          failure: {
            code: 'signature.payload_mismatch',
            details: { source: 'request_model', reason },
          },
        }),
      );
    },
  );

  describe.each(vectors.signatures as CompletionSignature[])(
    '$kind/$signer.signingAlgo',
    (vector) => {
      const {
        kind,
        signer: { signingAlgo },
      } = vector;
      if (signingAlgo !== 'ecdsa' && signingAlgo !== 'ed25519')
        throw new Error('Expected a classical signing vector');
      const originalRecoveryByte = Buffer.from(vector.signature, 'hex')[64];
      const recoveryCases =
        signingAlgo === 'ecdsa'
          ? vectors.ecdsaRecoveryBytes.map(({ value, equivalentTo }) => ({
              change: `recovery byte ${value}`,
              recoveryByte: value,
              code:
                equivalentTo === originalRecoveryByte
                  ? undefined
                  : 'signature.invalid',
            }))
          : [];
      test.each([
        { change: 'none', code: undefined },
        { change: 'equivalent hex', code: undefined },
        { change: 'request bytes', code: 'signature.payload_mismatch' },
        { change: 'response bytes', code: 'signature.payload_mismatch' },
        { change: 'signature bytes', code: 'signature.invalid' },
        { change: 'malformed hex', code: 'signature.format_invalid' },
        { change: 'short signature', code: 'signature.format_invalid' },
        { change: 'signed text', code: 'signature.payload_mismatch' },
        ...vectors.signerCases.map((variant) => ({
          change: variant.name,
          target: variant.target,
          replacement: variant[signingAlgo] as CompletionSignature['signer'],
          code: variant.code,
        })),
        { change: 'kind', code: 'signature.kind_mismatch' },
        ...recoveryCases,
      ])(
        'binds exact bytes, signer and kind: change=$change',
        async (scenario) => {
          const { change, code } = scenario;
          const signature =
            change === 'equivalent hex'
              ? {
                  ...vector,
                  signer: {
                    signingAlgo,
                    signingAddress: `0X${vector.signer.signingAddress.replace(/^0x/i, '').toUpperCase()}`,
                  },
                  signature: `0X${vector.signature.toUpperCase()}`,
                }
              : vector;
          const attested =
            'target' in scenario && scenario.target === 'attestation'
              ? scenario.replacement
              : vector.signer;
          const modelAttestation = await verifiedModelAttestation(
            attested.signingAddress,
            attested.signingAlgo,
          );
          const gatewayAttestation = await verifiedGatewayAttestation(
            attested.signingAddress,
            attested.signingAlgo,
          );
          let request = requestBody;
          let response = responseBody;
          if (change === 'request bytes')
            request = Buffer.concat([request, Buffer.from(' ')]);
          if (change === 'response bytes')
            response = Buffer.concat([response, Buffer.from(' ')]);
          const alteredSignature = { ...signature };
          if ('target' in scenario && scenario.target === 'receipt')
            alteredSignature.signer = scenario.replacement;
          if ('recoveryByte' in scenario) {
            const bytes = Buffer.from(signature.signature, 'hex');
            bytes[64] = scenario.recoveryByte;
            alteredSignature.signature = bytes.toString('hex');
          }
          if (change === 'signed text') alteredSignature.signedText += 'x';
          if (change === 'malformed hex') alteredSignature.signature = 'gg';
          if (change === 'short signature') alteredSignature.signature = '00';
          if (change === 'signature bytes') {
            const bytes = Buffer.from(
              signature.signature.replace(/^0x/i, ''),
              'hex',
            );
            bytes[0] ^= 1;
            alteredSignature.signature = bytes.toString('hex');
          }
          if (change === 'kind')
            alteredSignature.kind =
              kind === 'gateway' ? 'provider_tee' : 'gateway';
          const verify = () => {
            const params = {
              requestBody: request,
              responseBody: response,
              signature: alteredSignature,
            };
            if (kind === 'provider_tee')
              verifyModelResponse({ ...params, attestation: modelAttestation });
            else
              verifyGatewayResponse({
                ...params,
                attestation: gatewayAttestation,
              });
          };
          if (code === undefined) expect(verify).not.toThrow();
          else
            expect(verify).toThrow(
              expect.objectContaining({
                failure: expect.objectContaining({
                  code,
                  ...(change === 'kind'
                    ? {
                        details: {
                          expected: kind,
                          actual: alteredSignature.kind,
                        },
                      }
                    : {}),
                }),
              }),
            );
        },
      );
    },
  );
});

describe.each(pqVectors.cases)('$algorithm receipts', (vector) => {
  const signer = {
    signingAlgo: vector.algorithm as 'ml-dsa-65' | 'ml-dsa-87',
    signingAddress: vector.address,
  };
  // Only the fields that receipt verification reads.
  const attestation = {
    signer,
    modelKeyId: vector.modelKeyId,
    signingPublicKey: vector.publicKey,
    report: {
      signer,
      signingPublicKey: vector.publicKey,
      modelName: pqVectors.model,
    },
  };

  test.each(vector.receipts)('$kind accepts only its own', (receipt) => {
    const verify = (signature: string) => {
      const params = {
        requestBody: Buffer.from(pqVectors.request),
        responseBody: Buffer.from(pqVectors.response),
        signature: {
          signer,
          kind: receipt.kind as CompletionSignature['kind'],
          signedText: receipt.signedText,
          signature,
        },
      };
      if (receipt.kind === 'gateway') {
        verifyGatewayResponse({
          ...params,
          responseId: pqVectors.responseId,
          attestation: attestation as unknown as Parameters<
            typeof verifyGatewayResponse
          >[0]['attestation'],
        });
      } else {
        verifyModelResponse({
          ...params,
          endpointPath: '/v1/chat/completions',
          requestNonce: Buffer.from(pqVectors.requestNonce, 'hex'),
          attestation: attestation as unknown as Parameters<
            typeof verifyModelResponse
          >[0]['attestation'],
        });
      }
    };
    verify(receipt.signature);

    const rejected = new Map<string, string>(Object.entries(receipt.rejected));
    for (const { name, head, drop, tail } of pqVectors.edits) {
      const end = receipt.signature.length - drop;
      rejected.set(
        name,
        head + receipt.signature.slice(head.length, end) + tail,
      );
    }
    for (const other of pqVectors.cases) {
      for (const { kind, signature } of other.receipts) {
        if (signature !== receipt.signature)
          rejected.set(`${other.algorithm} ${kind} signature`, signature);
      }
    }

    const codes = new Map<string, string>();
    for (const [name, signature] of rejected) {
      try {
        verify(signature);
        codes.set(name, 'accepted');
      } catch (error) {
        codes.set(
          name,
          error instanceof VerificationError
            ? error.failure.code
            : String(error),
        );
      }
    }
    expect(codes).toEqual(
      new Map([...rejected.keys()].map((name) => [name, 'signature.invalid'])),
    );
  });
});
