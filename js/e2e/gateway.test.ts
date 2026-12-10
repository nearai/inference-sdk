import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import * as openai from 'openai';
import { InferenceClient as GenericInferenceClient } from '../dist/index.js';
import type {
  AttestationVerificationResult,
  InferenceChat,
  InferenceClientOptions,
  SigningAlgo,
  VerifiedCompletionResult,
} from '../dist/node.js';
import {
  AttestationClient,
  createPinnedTlsFetch,
  findModelAttestationsForSignature,
  InferenceClient,
  VerificationError,
  verifyGatewayAttestation,
  verifyGatewayResponse,
  verifyModelAttestation,
  verifyModelResponse,
} from '../dist/node.js';
import {
  requiredEnv,
  retryReceipt,
  sameSigner,
  selectedModels,
} from './helpers.ts';

async function retryChat<T>(send: () => Promise<T>): Promise<T> {
  try {
    return await send();
  } catch (error) {
    if (
      !(error instanceof openai.APIError) ||
      (error.status !== 500 && error.status !== 503)
    )
      throw error;
  }
  await delay(1000);
  return send();
}

type LiveModel = {
  id: string;
  provider: 'near' | 'chutes' | 'external';
};

const BASE_URL = `${requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '')}/`;
const API_KEY = requiredEnv('NEARAI_API_KEY');
const MODELS: LiveModel[] = selectedModels('chat');
const MODEL = MODELS.find(({ provider }) => provider === 'near')?.id;
assert.ok(MODEL, 'Expected a NEAR model for the E2EE/OHTTP client cases');
const CHAT_REQUEST = {
  model: MODEL,
  messages: [{ role: 'user', content: 'Reply with the single word OK.' }],
  // Reasoning tokens share this budget; leave room for a visible answer.
  max_completion_tokens: 1024,
} satisfies openai.OpenAI.ChatCompletionCreateParamsNonStreaming;

type ClientCase = {
  name: string;
  options: InferenceClientOptions;
};

const CLIENT_CASES: readonly ClientCase[] = [
  {
    name: 'unencrypted Chat',
    options: { apiKey: API_KEY, baseUrl: BASE_URL, e2ee: false },
  },
  {
    name: 'Ed25519 E2EE',
    options: {
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      e2eeVersion: 3,
      signingAlgo: 'ed25519',
    },
  },
  {
    name: 'ECDSA E2EE',
    options: {
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      e2eeVersion: 3,
      signingAlgo: 'ecdsa',
    },
  },
  {
    name: 'OHTTP with Ed25519 E2EE',
    options: {
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      e2eeVersion: 3,
      ohttp: true,
    },
  },
  {
    name: 'Ed25519 E2EE v4 (default)',
    options: {
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      signingAlgo: 'ed25519',
    },
  },
  {
    name: 'ECDSA E2EE v4',
    options: {
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      e2eeVersion: 4,
      signingAlgo: 'ecdsa',
    },
  },
  {
    name: 'OHTTP with Ed25519 E2EE v4',
    options: {
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      e2eeVersion: 4,
      ohttp: true,
    },
  },
];

for (const { id: model } of MODELS.filter(
  ({ provider }) => provider === 'near',
)) {
  for (const { name, options } of CLIENT_CASES) {
    for (const official of [false, true]) {
      test(`Node client verifies JSON and SSE with ${name}, model=${model}, official=${official}`, {
        timeout: 180_000,
      }, async () => {
        const inferenceClient = new InferenceClient(options);
        const preflight = await inferenceClient.verify(model);
        assert.equal(preflight.gateway.tlsBinding.kind, 'attested');
        assert.ok(preflight.models.length > 0);
        for (const report of preflight.models)
          assert.equal(report.gpuEvidence, 'verified');
        await verifyClientCompletions({
          inferenceClient,
          preflight,
          model,
          chat: official
            ? new openai.OpenAI({
                apiKey: API_KEY,
                baseURL: BASE_URL,
                fetch: inferenceClient.fetch,
                maxRetries: 0,
              }).chat
            : inferenceClient.chat,
          signingAlgo: options.signingAlgo,
          expectedSignatureKind:
            (options.e2ee && options.e2eeVersion !== 3) ||
            (model === MODEL &&
              options.e2ee &&
              options.signingAlgo === 'ed25519' &&
              !options.ohttp &&
              !official)
              ? 'provider_tee'
              : undefined,
        });
      });
    }
  }
}

for (const model of MODELS.filter(({ provider }) => provider !== 'near')) {
  for (const official of [false, true]) {
    test(`Node client handles ${model.provider} Chat: ${model.id}, official=${official}`, {
      timeout: 180_000,
    }, async () => {
      const inferenceClient = new InferenceClient({
        apiKey: API_KEY,
        baseUrl: BASE_URL,
        e2ee: false,
      });
      const preflight = await inferenceClient.verify(model.id);
      const chat = official
        ? new openai.OpenAI({
            apiKey: API_KEY,
            baseURL: BASE_URL,
            fetch: inferenceClient.fetch,
            maxRetries: 0,
          }).chat
        : inferenceClient.chat;
      if (model.provider === 'chutes') {
        const completion = await retryChat(() =>
          chat.completions.create({
            ...CHAT_REQUEST,
            model: model.id,
          }),
        );
        assert.ok(completion.id);
        assert.equal(completion.choices[0]?.finish_reason, 'stop');
        assert.ok(completion.choices[0]?.message.content?.trim());
        const verified = await retryReceipt(() =>
          inferenceClient.verifyResponse(completion.id),
        );
        assert.equal(verified.signature.kind, 'gateway');
        assertReceiptEvidence(verified, preflight);
      } else {
        await verifyClientCompletions({
          inferenceClient,
          preflight,
          chat,
          model: model.id,
          expectedSignatureKind: 'gateway',
        });
      }
    });
  }
}

for (const e2eeVersion of [3, 4] as const) {
  test(`Generic entry verifies E2EE v${e2eeVersion} JSON and SSE without peer TLS binding`, {
    timeout: 180_000,
  }, async () => {
    // Exercise the browser-compatible entry in Node, not browser networking/CORS.
    const inferenceClient = new GenericInferenceClient({
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      e2ee: true,
      e2eeVersion,
    });
    await verifyClientCompletions({
      inferenceClient,
      preflight: await inferenceClient.verify(CHAT_REQUEST.model),
      chat: inferenceClient.chat,
      expectedSignatureKind: e2eeVersion === 4 ? 'provider_tee' : undefined,
    });
  });
}

type VerifyClientCompletionsParams = {
  inferenceClient: Pick<InferenceClient, 'verifyResponse'>;
  preflight: AttestationVerificationResult;
  chat: InferenceChat;
  signingAlgo?: SigningAlgo;
  model?: string;
  expectedSignatureKind?: 'gateway' | 'provider_tee';
};

async function verifyClientCompletions({
  inferenceClient,
  preflight,
  chat,
  signingAlgo = 'ed25519',
  model = CHAT_REQUEST.model,
  expectedSignatureKind,
}: VerifyClientCompletionsParams): Promise<void> {
  const request = { ...CHAT_REQUEST, model };
  const completion = await retryChat(() => chat.completions.create(request));
  assert.ok(completion.id);
  assert.equal(completion.choices[0]?.finish_reason, 'stop');
  assert.ok(completion.choices[0]?.message.content?.trim());
  const verified = await retryReceipt(() =>
    inferenceClient.verifyResponse(completion.id),
  );
  assert.equal(verified.signature.signer.signingAlgo, signingAlgo);
  assertReceiptEvidence(verified, preflight);
  if (expectedSignatureKind) {
    assert.equal(verified.signature.kind, expectedSignatureKind);
  }

  const stream = await retryChat(() =>
    chat.completions.create({ ...request, stream: true }),
  );
  let completionId: string | undefined;
  let content = '';
  let finishReason: string | undefined;
  for await (const chunk of stream) {
    if (completionId !== undefined) assert.equal(chunk.id, completionId);
    completionId = chunk.id;
    content += chunk.choices[0]?.delta.content ?? '';
    const reason = chunk.choices[0]?.finish_reason;
    if (reason != null) finishReason = reason;
  }
  assert.ok(completionId, 'SSE must contain a completion ID');
  assert.equal(finishReason, 'stop', 'SSE must complete without truncation');
  assert.ok(content.trim(), 'Expected non-empty Chat content');
  const streamedId = completionId;
  const verifiedStream = await retryReceipt(() =>
    inferenceClient.verifyResponse(streamedId),
  );
  assert.equal(verifiedStream.signature.signer.signingAlgo, signingAlgo);
  assertReceiptEvidence(verifiedStream, preflight);
  if (expectedSignatureKind) {
    assert.equal(verifiedStream.signature.kind, expectedSignatureKind);
  }
}

function assertReceiptEvidence(
  receipt: VerifiedCompletionResult,
  preflight: AttestationVerificationResult,
): void {
  if (receipt.signatureKind === 'provider_tee') {
    const selected = preflight.models.find(
      (report) =>
        report.signer.signingAlgo === receipt.signature.signer.signingAlgo &&
        report.signingPublicKey !== undefined,
    );
    assert.ok(selected);
    const expected = preflight.models.filter((report) =>
      sameSigner(report.signer, selected.signer),
    );
    assert.ok(sameSigner(receipt.signature.signer, selected.signer));
    assert.deepEqual(receipt.attestations, expected);
  } else {
    assert.equal(receipt.attestation, preflight.gateway);
    assert.equal('attestations' in receipt, false);
  }
}

for (const selectedModel of MODELS) {
  for (const signingAlgo of ['ed25519', 'ecdsa'] as const) {
    test(`Standalone APIs handle ${selectedModel.provider} Chat: ${selectedModel.id}, ${signingAlgo}`, {
      timeout: 180_000,
    }, async () => {
      const bootstrapClient = new AttestationClient({
        apiKey: API_KEY,
        baseUrl: BASE_URL,
      });
      const fetchedGateway = await bootstrapClient.fetchGatewayAttestation({
        signingAlgo,
      });
      const gateway = await verifyGatewayAttestation({
        attestation: fetchedGateway.attestation,
        clientBinding: fetchedGateway.clientBinding,
      });
      assert.ok(
        gateway.tlsBinding.kind === 'attested',
        'Expected peer TLS binding',
      );
      const pinnedTlsFetch = createPinnedTlsFetch(
        gateway.tlsBinding.spkiFingerprint,
      );
      const attestationClient = new AttestationClient({
        apiKey: API_KEY,
        baseUrl: BASE_URL,
        fetch: pinnedTlsFetch,
      });

      const modelAttestations = [];
      if (selectedModel.provider === 'near') {
        const fetchedModelAttestations =
          await attestationClient.fetchModelAttestations({
            model: selectedModel.id,
            signingAlgo,
          });
        assert.ok(
          fetchedModelAttestations.attestations.length > 0,
          'Expected NEAR model evidence',
        );
        for (const attestation of fetchedModelAttestations.attestations) {
          const modelAttestation = await verifyModelAttestation({
            attestation,
            clientBinding: fetchedModelAttestations.clientBinding,
            policy: { gpuEvidence: 'required' },
          });
          modelAttestations.push(modelAttestation);
        }
      }
      const selectedAttestation = modelAttestations.find(
        (report) =>
          report.signer.signingAlgo === signingAlgo && report.signingPublicKey,
      );
      if (selectedModel.provider === 'near') assert.ok(selectedAttestation);

      // Chutes returns a Gateway receipt. Streaming is separately provider-gated,
      // so its live case uses JSON only.
      const streams =
        selectedModel.provider === 'chutes' ? [false] : [false, true];
      for (const stream of streams) {
        const requestBody = new TextEncoder().encode(
          JSON.stringify({ ...CHAT_REQUEST, model: selectedModel.id, stream }),
        );
        const sendChat = () =>
          pinnedTlsFetch(new URL('chat/completions', BASE_URL), {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${API_KEY}`,
              'Content-Type': 'application/json',
              'Accept-Encoding': 'identity',
              'x-no-aliasing': 'true',
              ...(selectedAttestation?.signingPublicKey && {
                'X-Model-Pub-Key': selectedAttestation.signingPublicKey,
              }),
            },
            body: requestBody,
          });
        let response = await sendChat();
        if (response.status === 500 || response.status === 503) {
          await response.body?.cancel();
          await delay(1000);
          response = await sendChat();
        }
        assert.equal(response.status, 200, 'Chat request must succeed');
        const responseBody = new Uint8Array(await response.arrayBuffer());
        const id = readCompletionId({ responseBody, stream });
        const signature = await retryReceipt(() =>
          attestationClient.fetchCompletionSignature({
            completionId: id,
            signingAlgo,
          }),
        );
        assert.equal(signature.signer.signingAlgo, signingAlgo);
        if (selectedModel.provider !== 'near') {
          assert.equal(signature.kind, 'gateway');
        }
        // Changing even whitespace must invalidate the receipt's byte binding.
        const altered = new Uint8Array([...responseBody, 0x20]);
        if (signature.kind === 'provider_tee') {
          assert.ok(selectedAttestation);
          const params = {
            requestBody,
            responseBody,
            signature,
            attestation: selectedAttestation,
          };
          verifyModelResponse(params);
          const matchingAttestations = findModelAttestationsForSignature({
            attestations: modelAttestations,
            signature,
          });
          assert.deepEqual(
            matchingAttestations,
            modelAttestations.filter((report) =>
              sameSigner(report.signer, selectedAttestation.signer),
            ),
          );
          assert.throws(
            () => verifyModelResponse({ ...params, responseBody: altered }),
            VerificationError,
          );
        } else {
          const params = {
            requestBody,
            responseBody,
            signature,
            attestation: gateway,
          };
          verifyGatewayResponse(params);
          assert.throws(
            () => verifyGatewayResponse({ ...params, responseBody: altered }),
            VerificationError,
          );
        }
      }
    });
  }
}

type ReadCompletionIdParams = {
  responseBody: Uint8Array;
  stream: boolean;
};

function readCompletionId({
  responseBody,
  stream,
}: ReadCompletionIdParams): string {
  const text = new TextDecoder().decode(responseBody);
  if (!stream) {
    const completion = JSON.parse(text);
    assert.equal(typeof completion.id, 'string');
    assert.equal(completion.choices[0]?.finish_reason, 'stop');
    assert.ok(completion.choices[0]?.message.content?.trim());
    return completion.id;
  }

  const events = text
    .replace(/\r\n|\r/g, '\n')
    .split('\n\n')
    .slice(0, -1)
    .map((record) =>
      record
        .split('\n')
        .flatMap((line) =>
          line === 'data'
            ? ['']
            : line.startsWith('data:')
              ? [line.slice(5).replace(/^ /, '')]
              : [],
        )
        .join('\n'),
    )
    .filter(Boolean);
  assert.equal(
    events.at(-1),
    '[DONE]',
    'SSE must finish before receipt verification',
  );
  const chunks = events
    .filter((event) => event !== '[DONE]')
    .map((event) => JSON.parse(event));
  const id = chunks[0]?.id;
  assert.equal(typeof id, 'string');
  let content = '';
  let finishReason: string | undefined;
  for (const chunk of chunks) {
    assert.equal(chunk.id, id);
    const choice = chunk.choices[0];
    content += choice?.delta.content ?? '';
    if (choice?.finish_reason != null) finishReason = choice.finish_reason;
  }
  assert.equal(finishReason, 'stop', 'SSE must complete without truncation');
  assert.ok(content.trim(), 'Expected non-empty Chat content');
  return id;
}
