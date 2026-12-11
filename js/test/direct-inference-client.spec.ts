import { Buffer } from 'node:buffer';
import nacl from 'tweetnacl';
import {
  DirectInferenceClient,
  type DirectInferenceClientOptions,
  type TdxQuoteVerificationResult,
} from '../src';
import { createModelAttestation, createModelQuote, sha256 } from './fixtures';

const baseUrl = 'https://model.test/v1';
const model = 'test-model';
const prompt = 'hello model';
const answer = 'hello direct';
const composes = [
  JSON.stringify({ services: { model: { image: 'model:revision-a' } } }),
  JSON.stringify({ services: { model: { image: 'model:revision-b' } } }),
];
const messages = [{ role: 'user' as const, content: prompt }];
function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    headers: { 'content-type': 'application/json' },
  });
}

function createDirectEndpoint(invalidSecondQuote = false) {
  const keyPair = nacl.sign.keyPair.fromSeed(Buffer.alloc(32, 7));
  const publicKey = Buffer.from(keyPair.publicKey).toString('hex');
  const quotes = new Map<string, TdxQuoteVerificationResult>();
  const signatures = new Map<string, Record<string, string>>();
  const requests: Request[] = [];
  function attestation(nonce: string, index: number) {
    const quoteId = `${nonce}:${index}`;
    const quote = createModelQuote({
      reportData: Buffer.concat([keyPair.publicKey, Buffer.from(nonce, 'hex')]),
      mrConfigId: Buffer.concat([
        Buffer.from([1]),
        sha256(composes[index]),
        Buffer.alloc(15),
      ]),
      debugEnabled: invalidSecondQuote && index === 1,
    });
    quotes.set(quoteId, quote);
    return {
      model_name: model,
      request_nonce: nonce,
      signing_algo: 'ed25519',
      signing_address: publicKey,
      signing_public_key: publicKey,
      intel_quote: quoteId,
      report_data: Buffer.from(quote.reportData).toString('hex'),
      event_log: createModelAttestation().eventLog,
      info: {
        instance_id: `instance-${index}`,
        tcb_info: { app_compose: composes[index] },
      },
    };
  }

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.pathname === '/v1/attestation/report') {
      const nonce = url.searchParams.get('nonce');
      if (nonce === null) throw new Error('Missing attestation nonce');
      const reports = composes.map((_, index) => attestation(nonce, index));
      return jsonResponse({ ...reports[0], all_attestations: reports });
    }
    if (url.pathname.startsWith('/v1/signature/')) {
      const id = url.pathname.slice('/v1/signature/'.length);
      const signature = signatures.get(id);
      if (signature === undefined) throw new Error(`No signature for ${id}`);
      return jsonResponse(signature);
    }
    if (url.pathname !== '/v1/chat/completions') {
      throw new Error(`Unexpected endpoint: ${url.pathname}`);
    }

    requests.push(request.clone());
    const requestBytes = Buffer.from(await request.arrayBuffer());
    const id = 'chat-direct';
    const response = jsonResponse({
      id,
      model,
      object: 'chat.completion',
      created: 0,
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: answer },
          finish_reason: 'stop',
        },
      ],
    });
    const responseBytes = Buffer.from(await response.clone().arrayBuffer());
    const text = `${model}:${sha256(requestBytes).toString('hex')}:${sha256(responseBytes).toString('hex')}`;
    signatures.set(id, {
      text,
      signature: Buffer.from(
        nacl.sign.detached(Buffer.from(text), keyPair.secretKey),
      ).toString('hex'),
      signing_address: publicKey,
      signing_algo: 'ed25519',
    });
    return response;
  };

  jest.spyOn(globalThis, 'fetch').mockImplementation(fetch);
  const tdxQuoteVerifier = (quoteId: string): TdxQuoteVerificationResult => {
    const quote = quotes.get(quoteId);
    if (quote === undefined) throw new Error('Unknown fixture quote');
    return quote;
  };
  const options: DirectInferenceClientOptions = {
    baseUrl,
    modelVerification: { verifiers: { tdxQuote: tdxQuoteVerifier } },
  };
  return { requests, options };
}

describe('DirectInferenceClient', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('default plaintext Chat and receipt', async () => {
    const { options, requests } = createDirectEndpoint();
    const client = new DirectInferenceClient(options);
    const completion = await client.chat.completions.create({
      model,
      messages,
    });
    expect(completion.choices[0].message.content).toBe(answer);
    expect(requests).toHaveLength(1);
    expect((await requests[0].json()).messages).toEqual(messages);
    expect(requests[0].headers.has('x-client-pub-key')).toBe(false);
    const receipt = await client.verifyResponse(completion.id);
    expect(receipt.id).toBe(completion.id);
    expect(receipt.signatureKind).toBe('provider_tee');
    expect(receipt.attestations).toHaveLength(2);
  });

  test('rejects invalid attestation before Chat', async () => {
    const { options, requests } = createDirectEndpoint(true);
    const client = new DirectInferenceClient(options);
    await expect(
      client.fetch(
        new Request(`${baseUrl}/chat/completions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ model, messages }),
        }),
      ),
    ).rejects.toMatchObject({ failure: { code: 'policy.debug_enabled' } });
    expect(requests).toHaveLength(0);
  });
});
