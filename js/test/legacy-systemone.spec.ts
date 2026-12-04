import { InferenceClient } from '../src';
import { tlsFingerprint } from './fixtures';
import {
  aggregatorHeader,
  baseUrl,
  inferenceClientOptions,
  keyHex,
  keyPair,
  mockNodeGatewayAttestation,
  model,
  TestNodeInferenceClient,
} from './inference-client-fixtures';

import {
  decisionGateway,
  decisionRequest,
  decisionResponse,
  imagePart,
  imageRequest,
  boxBounds,
} from './systemone-fixtures';
import type { SystemOneRequest } from '../src/types/legacy-systemone';
describe('legacy-systemone decisions', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  test.each([undefined, null, 0.82])(
    'preserves JSON images and verifies Box receipts with confidence %s',
    async (confidence) => {
      const answer = {
        type: 'box',
        box: { ...boxBounds, future: 'preserved' },
        ...(confidence === undefined ? {} : { confidence }),
        future: { preserved: true },
      };
      const response = {
        ...decisionResponse,
        answers: { region: answer, present: { type: 'noul', noul: 0.98 } },
      };
      const fixture = decisionGateway({ response });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const result = await client.systemone.create(imageRequest);
      expect(await fixture.requests[0].json()).toEqual(imageRequest);
      expect(result.data.answers.region).toEqual(answer);
      if (result.data.answers.region.type !== 'box')
        throw new Error('expected box');
      result.data.answers.region.box.top = 0;
      await expect(
        client.verifyResponse(result.decisionId),
      ).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each(['native', 'fetch'])(
    '%s preserves JSON assets, reference strings, and receipt bytes',
    async (entrypoint) => {
      const request = {
        model,
        assets: {
          '<photo>': { format: 'png', data_base64: 'ZmFrZS1pbWFnZQ==' },
        },
        state: { '<photo>': ['<photo>', imagePart] },
        questions: {
          region: { type: 'box', instructions: 'Locate <photo> — now' },
          match: {
            type: 'score',
            instructions: 'Rate the match.',
            criteria: ['Different', '<photo>'],
          },
        },
      } satisfies SystemOneRequest;
      const legend = { '0': 'Different', '1': '<photo>' };
      const fixture = decisionGateway({
        response: {
          ...decisionResponse,
          answers: {
            region: { type: 'box', box: boxBounds },
            match: {
              type: 'score',
              score: 1,
              confidence: 0.9,
              probabilities: { '0': 0.1, '1': 0.9 },
              legend,
            },
          },
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      const body =
        entrypoint === 'native'
          ? JSON.stringify(request)
          : `${JSON.stringify(request, null, 2)}\n`;
      let id: string;
      if (entrypoint === 'native') {
        const result = await client.systemone.create(request);
        expect(result.data.answers.match).toMatchObject({ legend });
        id = result.decisionId;
      } else {
        const response = await client.fetch(`${baseUrl}systemone`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
        });
        expect((await response.json()).answers.match.legend).toEqual(legend);
        id = response.headers.get('x-generation-id') ?? '';
      }
      expect(await fixture.requests[0].text()).toBe(body);
      await expect(client.verifyResponse(id)).resolves.toMatchObject({
        signatureKind: 'gateway',
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([
    { type: 'box' },
    { type: 'box', box: null },
    { type: 'box', box: { bottom: 1, left: 0, right: 1 } },
    ...[null, true, '0.31'].map((top) => ({
      type: 'box',
      box: { ...boxBounds, top },
    })),
    { type: 'box', box: boxBounds, confidence: '0.82' },
  ])(
    'rejects malformed Box answer %j without retaining a receipt',
    async (answer) => {
      const fixture = decisionGateway({
        response: {
          ...decisionResponse,
          answers: { region: answer },
        },
      });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(client.systemone.create(imageRequest)).rejects.toMatchObject(
        {
          failure: { code: 'api.invalid_response' },
        },
      );
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
    },
  );

  test.each([false, true])(
    'verifies exact response bytes (provider TEE: %s) through pinned Node transport',
    async (tee) => {
      const fixture = decisionGateway({ tee });
      mockNodeGatewayAttestation({ gateway: fixture.gateway });
      const unpinned = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Must use pinned transport'));
      const client = new TestNodeInferenceClient(
        {
          ...inferenceClientOptions(fixture.gateway),
          e2ee: false,
          headers: {
            [aggregatorHeader.name]: aggregatorHeader.value,
            'x-model-pub-key': 'stale',
            'x-signing-algo': 'ed25519',
            'x-client-pub-key': 'stale',
            'x-encryption-version': '2',
            'x-encrypt-all-fields': 'true',
          },
        },
        fixture.fetch,
      );
      const result = await client.systemone.create(decisionRequest, {
        headers: {
          'Content-Length': '0',
          'Content-Encoding': 'gzip',
          'Content-MD5': 'old-body',
          Digest: 'sha-256=old-body',
          'Content-Digest': 'sha-256=:old-body:',
          'Repr-Digest': 'sha-256=:old-body:',
        },
      });
      expect(result.data).toMatchObject(decisionResponse);
      expect(result.decisionId).toBe('decision-receipt');
      // Verification is bound to captured bytes even when the displayed value is edited.
      result.data.model = 'caller-edited';
      const verified = await client.verifyResponse(result.decisionId);
      expect(verified.id).toBe(result.decisionId);
      expect(verified.completionId).toBe(result.decisionId);
      expect(verified.signatureKind).toBe(tee ? 'provider_tee' : 'gateway');
      expect(verified.attestation.signer.signingAddress).toBe(
        keyHex(keyPair(tee ? 2 : 1).publicKey),
      );
      expect(await client.verifyResponse(result.decisionId)).toBe(verified);
      expect(fixture.signaturePaths).toEqual([
        '/v1/signature/decision-receipt',
      ]);
      expect(fixture.requests).toHaveLength(1);
      expect(JSON.parse(await fixture.requests[0].text())).toEqual(
        decisionRequest,
      );
      for (const name of [
        'x-signing-algo',
        'x-client-pub-key',
        'x-encryption-version',
        'x-encrypt-all-fields',
        'content-length',
        'content-encoding',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
      ])
        expect(fixture.requests[0].headers.has(name)).toBe(false);
      expect(fixture.requests[0].headers.get('x-model-pub-key')).toBe(
        tee ? keyHex(keyPair(2).publicKey) : null,
      );
      expect(fixture.requests[0].headers.get('x-no-aliasing')).toBe('true');
      expect(client.pinnedSpkiFingerprints).toEqual([tlsFingerprint]);
      expect(unpinned).not.toHaveBeenCalled();
    },
  );

  test.each([
    { status: 400, missingId: false, code: 'api.http_status' },
    { status: 200, missingId: true, code: 'api.invalid_response' },
  ])('preserves $code when response cleanup fails', async (scenario) => {
    for (const alreadyErrored of [false, true]) {
      const fixture = decisionGateway(scenario);
      const cause = new Error('response cleanup failed');
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          const url = input instanceof Request ? input.url : String(input);
          const response = await fixture.fetch(input, init);
          if (url.endsWith('/systemone')) {
            return new Response(
              new ReadableStream({
                start(controller) {
                  if (alreadyErrored) controller.error(cause);
                },
                cancel() {
                  return Promise.reject(cause);
                },
              }),
              response,
            );
          }
          return response;
        });
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({
        name: 'ApiError',
        failure: { code: scenario.code },
        retryable: false,
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    }
  });

  test.each([
    { missingId: true },
    { decisionId: '' },
    { malformed: true },
    { status: 429 },
  ])(
    'rejects invalid/failed responses without replay: %j',
    async (scenario) => {
      const fixture = decisionGateway(scenario);
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });
      await expect(
        client.systemone.create(decisionRequest),
      ).rejects.toMatchObject({ name: 'ApiError' });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each([true, false])(
    'rejects runtime stream=%s before preflight',
    async (stream) => {
      const fetch = jest.spyOn(globalThis, 'fetch');
      const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });
      const request = { ...decisionRequest, stream };

      await expect(client.systemone.create(request)).rejects.toMatchObject({
        failure: { code: 'api.invalid_input' },
      });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test('rejects invalid request headers through the returned promise', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch');
    const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });

    const operation = client.systemone.create(decisionRequest, {
      headers: { 'x-client': 'invalid\nvalue' },
    });

    await expect(operation).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'headers', reason: 'invalid_header_value' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test.each(['constructor', 'prototype', '__proto__'])(
    'preserves %s as a question name, choice label, and structured context key',
    async (name) => {
      const request: SystemOneRequest = {
        model,
        state: { [name]: 'context' },
        questions: {
          [name]: { type: 'noul', instructions: { [name]: 'description' } },
          action: {
            type: 'choice',
            instructions: 'Choose an action.',
            criteria: { [name]: null, ok: 'Continue' },
          },
        },
      };
      const response = {
        model,
        answers: {
          [name]: { type: 'noul', noul: 0.8 },
          action: {
            type: 'choice',
            choice: name,
            confidence: 0.7,
            probabilities: { [name]: 0.7, ok: 0.3 },
          },
        },
        usage: { input_tokens: 10, output_tokens: 2 },
      };
      const fixture = decisionGateway({ response });
      jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
      const client = new InferenceClient({
        ...inferenceClientOptions(fixture.gateway),
        e2ee: false,
      });

      const result = await client.systemone.create(request);
      const sent = await fixture.requests[0].json();
      expect(sent).toEqual(request);
      expect(result.data.answers).toEqual(response.answers);
      const verified = await client.verifyResponse(result.decisionId);
      expect(verified.signatureKind).toBe('gateway');
    },
  );

  test('leaves question business validation to the server', async () => {
    const fixture = decisionGateway({ status: 400 });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });

    await expect(
      client.systemone.create({ ...decisionRequest, questions: {} }),
    ).rejects.toMatchObject({
      failure: { code: 'api.http_status', details: { status: 400 } },
    });
    expect(fixture.requests).toHaveLength(1);
  });
});
