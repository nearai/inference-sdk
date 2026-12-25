import { Buffer } from 'node:buffer';
import { ethers } from 'ethers';
import vectors from '../../test-fixtures/response-signatures.json';
import {
  type CompletionSignature,
  verifyGatewayResponse,
  verifyModelResponse,
} from '../src/browser';
import { createModelAttestation, sha256 } from './fixtures';

const requestBody = Buffer.from(vectors.request);
const responseBody = Buffer.from(vectors.response);
type ClassicalVector = CompletionSignature & {
  signer: { signingAlgo: 'ecdsa' | 'ed25519' };
};
const signatures = vectors.signatures as ClassicalVector[];

type Exchange = {
  signature: CompletionSignature;
  requestBody: Uint8Array;
  responseBody: Uint8Array;
};

// These checks start from an attested identity. Quote verification has its own suite.
function verifier(vector: CompletionSignature) {
  return (changes: Partial<Exchange> = {}, signer = vector.signer) => {
    const exchange = {
      signature: vector,
      requestBody,
      responseBody,
      ...changes,
    };
    const report = createModelAttestation({ signer });
    const evidence = {
      signer,
      tcbStatus: 'UpToDate' as const,
      advisoryIds: [],
      deployment: { appCompose: report.appCompose, runtimeMeasurements: {} },
    };
    if (vector.kind === 'provider_tee') {
      verifyModelResponse({
        ...exchange,
        attestation: { ...evidence, report, gpuEvidence: 'not_provided' },
      });
    } else {
      verifyGatewayResponse({
        ...exchange,
        attestation: {
          ...evidence,
          report: { ...report, reportedQuoteData: '00'.repeat(64) },
          tlsBinding: { kind: 'none' },
        },
      });
    }
  };
}

function failure(code: string, details?: object) {
  return expect.objectContaining({
    failure: details ? { code, details } : expect.objectContaining({ code }),
  });
}

test('rejects a model signature that names a different model', async () => {
  const wallet = new ethers.Wallet('11'.repeat(32));
  const request = Buffer.from('{"model":"alias"}');
  const signedText = `canonical-model:${sha256(request).toString('hex')}:${sha256(responseBody).toString('hex')}`;
  const verify = verifier({
    kind: 'provider_tee',
    signedText,
    signature: await wallet.signMessage(signedText),
    signer: { signingAlgo: 'ecdsa', signingAddress: wallet.address },
  });
  expect(() => verify({ requestBody: request })).toThrow(
    failure('signature.payload_mismatch', {
      source: 'signed_payload',
      reason: 'text_mismatch',
    }),
  );
});

test.each(vectors.invalidModelRequests)(
  'rejects model request $request with $reason',
  ({ request, reason }) => {
    const model = signatures.find((s) => s.kind === 'provider_tee');
    if (!model) throw new Error('Missing model signature fixture');
    const verify = verifier(model);
    expect(() => verify({ requestBody: Buffer.from(request) })).toThrow(
      failure('signature.payload_mismatch', {
        source: 'request_model',
        reason,
      }),
    );
  },
);

describe.each(signatures)('$kind/$signer.signingAlgo', (vector) => {
  const {
    kind,
    signer: { signingAlgo, signingAddress },
  } = vector;
  const verify = verifier(vector);

  test('accepts the original bytes and equivalent hex', () => {
    verify();
    verify({
      signature: {
        ...vector,
        signer: {
          signingAlgo,
          signingAddress: `0X${signingAddress.replace(/^0x/i, '').toUpperCase()}`,
        },
        signature: `0X${vector.signature.toUpperCase()}`,
      },
    });
  });

  test.each(vectors.signerCases)('$name', (scenario) => {
    const signer = scenario[signingAlgo] as CompletionSignature['signer'];
    if (scenario.target === 'receipt') {
      expect(() => verify({ signature: { ...vector, signer } })).toThrow(
        failure(scenario.code),
      );
    } else {
      expect(scenario.target).toBe('attestation');
      expect(() => verify({}, signer)).toThrow(failure(scenario.code));
    }
  });

  test('checks the signature kind before reading the request', () => {
    const actual = kind === 'gateway' ? 'provider_tee' : 'gateway';
    expect(() =>
      verify({
        requestBody: Buffer.alloc(0),
        signature: { ...vector, kind: actual },
      }),
    ).toThrow(failure('signature.kind_mismatch', { expected: kind, actual }));
  });

  const altered = Buffer.from(vector.signature, 'hex');
  altered[0] ^= 1;
  test.each([
    {
      name: 'request bytes',
      changes: { requestBody: Buffer.concat([requestBody, Buffer.from(' ')]) },
      code: 'signature.payload_mismatch',
    },
    {
      name: 'response bytes',
      changes: {
        responseBody: Buffer.concat([responseBody, Buffer.from(' ')]),
      },
      code: 'signature.payload_mismatch',
    },
    {
      name: 'signed text',
      changes: {
        signature: { ...vector, signedText: `${vector.signedText}x` },
      },
      code: 'signature.payload_mismatch',
    },
    {
      name: 'signature bytes',
      changes: { signature: { ...vector, signature: altered.toString('hex') } },
      code: 'signature.invalid',
    },
    {
      name: 'malformed hex',
      changes: { signature: { ...vector, signature: 'gg' } },
      code: 'signature.format_invalid',
    },
    {
      name: 'short signature',
      changes: { signature: { ...vector, signature: '00' } },
      code: 'signature.format_invalid',
    },
  ])('rejects changed $name', ({ changes, code }) => {
    expect(() => verify(changes)).toThrow(failure(code));
  });

  if (kind === 'provider_tee') {
    test.each(vectors.modelRequestBytes)('$name', ({ hex, source, reason }) => {
      expect(() => verify({ requestBody: Buffer.from(hex, 'hex') })).toThrow(
        failure('signature.payload_mismatch', { source, reason }),
      );
    });
  }

  if (signingAlgo === 'ecdsa') {
    test.each(vectors.ecdsaRecoveryBytes)(
      'recovery byte $value',
      ({ value, equivalentTo }) => {
        const bytes = Buffer.from(vector.signature, 'hex');
        const original = bytes[64];
        bytes[64] = value;
        const signature = { ...vector, signature: bytes.toString('hex') };
        if (equivalentTo === original) verify({ signature });
        else
          expect(() => verify({ signature })).toThrow(
            failure('signature.invalid'),
          );
      },
    );
  }
});
