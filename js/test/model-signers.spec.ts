import { Buffer } from 'node:buffer';
import nacl from 'tweetnacl';
import { InferenceClient, getSdkError } from '../src/browser';
import { createEcdsaGateway, modelPublicKey } from './ecdsa-gateway-fixtures';
import {
  baseUrl,
  chatRequest,
  createSignatureFetch,
  createTestGateway,
  eventLog,
  inferenceClientOptions,
  jsonResponse,
  keyHex,
  keyPair,
  mockProviderSignatures,
  model,
} from './inference-client-fixtures';

describe('verified model signers', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('skips a report without a public key and retains the selected nonadjacent signer group', async () => {
    const gateway = createTestGateway({ includeSecondModelAttestation: true });
    const fetch = createSignatureFetch(gateway);
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const request = new Request(input, init);
      const response = await fetch(request);
      const url = new URL(request.url);
      if (
        url.pathname === '/v1/attestation/report' &&
        url.searchParams.has('model')
      ) {
        const body = await response.json();
        body.model_attestations.push(body.model_attestations[0]);
        body.model_attestations.unshift({
          ...body.model_attestations[1],
          signing_public_key: null,
        });
        return jsonResponse(body);
      }
      return response;
    });
    const client = new InferenceClient(inferenceClientOptions(gateway));

    const result = await client.verifyDeployment(model);
    expect(result.models.map(({ signer }) => signer.signingAddress)).toEqual([
      keyHex(keyPair(3).publicKey),
      keyHex(keyPair(2).publicKey),
      keyHex(keyPair(3).publicKey),
      keyHex(keyPair(2).publicKey),
    ]);
    for (const attestation of [result.gateway, ...result.models]) {
      expect(attestation.report).toMatchObject({
        signer: attestation.signer,
        intelQuote: `${attestation.signer.signingAddress}:${attestation.report.nonce}`,
        eventLog,
        appCompose: attestation.deployment.appCompose,
      });
    }

    const response = await client.fetch(
      `${baseUrl}chat/completions`,
      chatRequest({ messages: [{ role: 'user', content: 'hello model' }] }),
    );

    await expect(response.json()).resolves.toMatchObject({
      choices: [{ message: { content: 'hello client' } }],
    });
    expect(gateway.state.decryptedRequestContent).toEqual(['hello model']);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    const receipt = await client.verifyResponse('chatcmpl-test');
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(result.models[0].signingPublicKey).toBeUndefined();
    expect(receipt.attestations).toEqual([result.models[1], result.models[3]]);
  });

  test.each([
    { e2ee: false, stream: false },
    { e2ee: true, stream: true },
  ])(
    'retains shared-signer reports for Chat (e2ee=$e2ee, stream=$stream)',
    async ({ e2ee, stream }) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      mockProviderSignatures(gateway);
      const deployment = jest.fn();
      const options = inferenceClientOptions(gateway);
      const client = new InferenceClient({
        ...options,
        e2ee,
        modelVerification: {
          ...options.modelVerification,
          policy: { deployment },
        },
      });
      const preflight = await client.verifyDeployment(model);
      expect(preflight.models).toHaveLength(2);
      expect(preflight.models[0].report.intelQuote).not.toBe(
        preflight.models[1].report.intelQuote,
      );
      expect(deployment).toHaveBeenCalledTimes(2);

      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({
          stream,
          messages: [{ role: 'user', content: 'hello model' }],
        }),
      );
      await response.text();
      const verified = await client.verifyResponse(
        stream
          ? 'chatcmpl-stream'
          : e2ee
            ? 'chatcmpl-test'
            : 'chatcmpl-plaintext',
      );
      expect(verified.signatureKind).toBe('provider_tee');
      if (verified.signatureKind !== 'provider_tee')
        throw new Error('Expected model receipt');
      expect(verified.attestations).toEqual(preflight.models);
      expect(deployment).toHaveBeenCalledTimes(2);

      expect(gateway.state.modelAttestationRequests).toBe(1);
    },
  );

  test.each([false, true])(
    'keeps Gateway receipts separate from model reports (stream=%s)',
    async (stream) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(createSignatureFetch(gateway, 'gateway'));
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee: false,
      });
      const preflight = await client.verifyDeployment(model);
      expect(preflight.models).toHaveLength(2);
      const response = await client.fetch(
        `${baseUrl}chat/completions`,
        chatRequest({ stream, messages: [{ role: 'user', content: 'hello' }] }),
      );
      await response.text();
      const receipt = await client.verifyResponse(
        stream ? 'chatcmpl-stream' : 'chatcmpl-plaintext',
      );
      if (receipt.signatureKind !== 'gateway')
        throw new Error('Expected Gateway receipt');
      expect(receipt.attestation).toEqual(preflight.gateway);
      expect(receipt).not.toHaveProperty('attestations');
    },
  );

  test('stops before verifying the next model when the first report fails', async () => {
    const gateway = createTestGateway({
      includeSecondModelAttestation: true,
      sharedModelSigner: true,
    });
    mockProviderSignatures(gateway);
    const first = new Error('first report');
    const intel = jest.fn((_quote: string) => {
      throw first;
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      modelVerification: { verifiers: { cpu: { intel } } },
    });
    await expect(client.verifyDeployment(model)).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
      cause: first,
      partialResult: { models: [] },
    });
    expect(intel).toHaveBeenCalledTimes(1);
    expect(intel.mock.calls[0][0]).not.toMatch(/:replica-2$/);
  });

  test.each([
    ['quote', 'quote.verification_failed'],
    ['debug', 'policy.debug_enabled'],
    ['policy', 'policy.deployment_rejected'],
  ] as const)(
    'retains only the first report when the second shared-signer %s fails before Chat',
    async (failure, code) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      mockProviderSignatures(gateway);
      const deployment = jest
        .fn()
        .mockResolvedValueOnce(undefined)
        .mockRejectedValueOnce(new Error('second deployment rejected'));
      const intel = jest.fn((quote: string) => {
        if (failure === 'quote' && quote.endsWith(':replica-2'))
          throw new Error('second quote rejected');
        const result = gateway.tdxQuoteVerifier(quote);
        return failure === 'debug' && quote.endsWith(':replica-2')
          ? { ...result, debugEnabled: true }
          : result;
      });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        modelVerification: {
          verifiers: { cpu: { intel } },
          policy: { deployment },
        },
      });
      const error = await client.chat.completions
        .create({ model, messages: [{ role: 'user', content: 'hello model' }] })
        .catch(getSdkError);
      expect(error).toMatchObject({
        failure: { code },
        partialResult: {
          gateway: { signer: { signingAddress: keyHex(keyPair(1).publicKey) } },
          models: [{ report: { intelQuote: intel.mock.calls[0][0] } }],
        },
      });
      expect(JSON.stringify(error)).not.toContain('intelQuote');
      expect(intel).toHaveBeenCalledTimes(2);
      expect(deployment).toHaveBeenCalledTimes(failure === 'policy' ? 2 : 1);
      expect(gateway.state).toMatchObject({
        gatewayAttestationRequests: 1,
        metadataModels: [model],
        modelAttestationRequests: 1,
        completionRequests: 0,
      });
    },
  );

  test('keeps the request signer group after a later attestation refresh', async () => {
    const gateway = createTestGateway({
      includeSecondModelAttestation: true,
      sharedModelSigner: true,
    });
    mockProviderSignatures(gateway);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      attestationCacheTimeToLiveMs: 0,
    });
    const completion = await client.chat.completions.create({
      model,
      messages: [{ role: 'user', content: 'hello model' }],
    });
    const refreshed = await client.verifyDeployment(model);
    const receipt = await client.verifyResponse(completion.id);
    if (receipt.signatureKind !== 'provider_tee')
      throw new Error('Expected model receipt');
    expect(receipt.attestations).toHaveLength(2);
    expect(receipt.attestations[0].report.nonce).not.toBe(
      refreshed.models[0].report.nonce,
    );
    expect(receipt.attestations[0].report.nonce).toBe(
      receipt.attestations[1].report.nonce,
    );
    expect(gateway.state.modelAttestationRequests).toBe(2);
  });

  test.each([false, true])(
    'rejects a provider signature from a different verified model candidate (e2ee=%s)',
    async (e2ee) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
      });
      const signWithSelectedKey = gateway.createProviderSignature;
      const otherKey = keyPair(3);
      jest
        .spyOn(gateway, 'createProviderSignature')
        .mockImplementation((requestBody, responseBody) => {
          const signature = signWithSelectedKey(requestBody, responseBody);
          return {
            ...signature,
            signing_address: keyHex(otherKey.publicKey),
            signature: keyHex(
              nacl.sign.detached(
                Buffer.from(signature.text),
                otherKey.secretKey,
              ),
            ),
          };
        });
      mockProviderSignatures(gateway);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        e2ee,
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'hello' }],
      });

      expect(
        gateway.state.completionRequestsSeen[0].headers.get('x-model-pub-key'),
      ).toBe(keyHex(keyPair(2).publicKey));
      await expect(client.verifyResponse(completion.id)).rejects.toMatchObject({
        failure: { code: 'signature.signer_mismatch' },
      });
    },
  );
});

describe('ECDSA Chat', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test.each([
    { signatureKind: 'provider_tee', e2ee: true, stream: false },
    { signatureKind: 'provider_tee', e2ee: false, stream: true },
    { signatureKind: 'gateway', e2ee: false, stream: false },
    { signatureKind: 'gateway', e2ee: true, stream: true },
  ] as const)(
    'verifies ECDSA Chat and its original evidence group (e2ee=$e2ee, stream=$stream, kind=$signatureKind)',
    async ({ e2ee, stream, signatureKind }) => {
      const gateway = createEcdsaGateway({
        signatureKind,
        modelReportCount: 2,
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
      const client = new InferenceClient({
        baseUrl,
        headers: { authorization: 'Bearer test-token' },
        signingAlgo: 'ecdsa',
        e2ee,
        e2eeVersion: 3,
        gatewayVerification: {
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
        modelVerification: {
          verifiers: { cpu: { intel: gateway.tdxQuoteVerifier } },
        },
      });
      const preflight = await client.verifyDeployment(model);
      expect(preflight.models).toHaveLength(2);
      const response = await client.fetch(`${baseUrl}chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          model,
          stream,
          messages: [{ role: 'user', content: 'private ECDSA request' }],
        }),
      });
      const plaintext = await response.text();
      if (stream) {
        expect(plaintext).toContain('"content":"private ECDSA response"');
        expect(plaintext).toContain('data: [DONE]');
      } else {
        expect(JSON.parse(plaintext)).toMatchObject({
          choices: [{ message: { content: 'private ECDSA response' } }],
        });
      }
      const receipt = await client.verifyResponse('chatcmpl-ecdsa');
      expect(receipt.signatureKind).toBe(signatureKind);
      if (receipt.signatureKind === 'provider_tee') {
        expect(receipt.attestations).toEqual(preflight.models);
      } else {
        expect(receipt.attestation).toEqual(preflight.gateway);
        expect(receipt).not.toHaveProperty('attestations');
      }
      expect(gateway.state.decryptedPrompts).toEqual(['private ECDSA request']);
      expect(gateway.state.attestationAlgorithms).toEqual(['ecdsa', 'ecdsa']);
      expect(gateway.state.signatureAlgorithms).toEqual(['ecdsa']);
      expect(gateway.state.completionHeaders).toHaveLength(1);
      const headers = gateway.state.completionHeaders[0];
      expect(headers.get('x-model-pub-key')).toBe(modelPublicKey);
      expect(headers.get('x-encryption-version')).toBe(e2ee ? '3' : null);
      if (e2ee) {
        expect(headers.get('x-signing-algo')).toBe('ecdsa');
        expect(headers.get('x-client-pub-key')).toHaveLength(128);
        expect(headers.get('x-encrypt-all-fields')).toBe('true');
      } else {
        expect(headers.has('x-signing-algo')).toBe(false);
        expect(headers.has('x-client-pub-key')).toBe(false);
        expect(headers.has('x-encrypt-all-fields')).toBe(false);
      }
    },
  );
});
