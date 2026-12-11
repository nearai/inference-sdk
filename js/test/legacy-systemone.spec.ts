import invalidRequests from '../../test-fixtures/systemone-legacy-invalid-requests.json';
import legacyBody from '../../test-fixtures/systemone-legacy.json';
import legacyBox from '../../test-fixtures/systemone-legacy-box.json';
import { InferenceClient, type SystemOneRequest } from '../src';
import {
  baseUrl,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';
import { decisionGateway, decisionRequest } from './systemone-fixtures';

describe('legacy-systemone decisions', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  test('preserves body and receipt IDs', async () => {
    const fixture = decisionGateway({
      response: legacyBody,
      decisionId: 'receipt-id',
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(fixture.fetch);
    const client = new InferenceClient({
      ...inferenceClientOptions(fixture.gateway),
      e2ee: false,
    });
    const result = await client.systemone.create({
      model,
      state: 'hello',
      questions: { q: { type: 'noul', instructions: 'OK?' } },
    });
    expect(result.data).toMatchObject(legacyBody);
    expect(result.decisionId).toBe('receipt-id');
    expect((await client.verifyResponse(result.decisionId)).id).toBe(
      result.decisionId,
    );
    expect(fixture.requests).toHaveLength(1);
  });

  test.each([undefined, null, 0.82])(
    'preserves JSON images and verifies Box receipts with confidence %s',
    async (confidence) => {
      const imageRequest = { model, ...legacyBox.request } as SystemOneRequest;
      const answer = {
        ...legacyBox.response.answers.region,
        ...(confidence === undefined ? {} : { confidence }),
      };
      const response = {
        ...legacyBox.response,
        answers: { ...legacyBox.response.answers, region: answer },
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

  test.each([
    { missingId: true },
    { decisionId: '' },
    { malformed: true },
    {
      response: {
        ...legacyBody,
        usage: { input_tokens: null, output_tokens: 0 },
      },
    },
    {
      response: {
        ...legacyBody,
        usage: { input_tokens: 0, output_tokens: null },
      },
    },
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
      ).rejects.toMatchObject({
        failure: {
          code:
            'status' in scenario ? 'api.http_status' : 'api.invalid_response',
        },
      });
      await expect(
        client.verifyResponse('decision-receipt'),
      ).rejects.toMatchObject({
        failure: { code: 'api.completion_not_found' },
      });
      expect(fixture.requests).toHaveLength(1);
      expect(fixture.signaturePaths).toHaveLength(0);
    },
  );

  test.each(invalidRequests)(
    'rejects $name before preflight',
    async (scenario) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('unexpected preflight'));
      const client = new InferenceClient({
        baseUrl,
        apiKey: 'test-key',
        e2ee: scenario.e2ee ?? false,
        ohttp: scenario.ohttp ?? false,
        signingAlgo: 'ed25519',
      });
      const request = {
        state: decisionRequest.state,
        questions: decisionRequest.questions,
        ...scenario.fields,
      };
      await expect(
        client.systemone.create(request as SystemOneRequest),
      ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test.each([
    { 'x-client': 'invalid\nvalue' },
    { 'invalid name': 'value' },
  ] as HeadersInit[])(
    'rejects invalid request headers before preflight: %j',
    async (headers) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('unexpected preflight'));
      const client = new InferenceClient({ baseUrl, apiKey: 'test-key' });
      await expect(
        client.systemone.create(decisionRequest, { headers }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_input',
          details: { field: 'headers', reason: 'invalid_header_value' },
        },
      });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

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
