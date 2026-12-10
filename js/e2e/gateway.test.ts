import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as openai from 'openai';
import { InferenceClient as GenericInferenceClient } from '../dist/index.js';
import type {
  AttestationVerificationResult,
  InferenceChat,
  InferenceClientOptions,
  SigningAlgo,
  VerifiedCompletionResult,
} from '../dist/node.js';
import { InferenceClient } from '../dist/node.js';
import {
  requiredEnv,
  retryReceipt,
  sameSigner,
  selectedModels,
} from './helpers.ts';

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
        const inferenceClient = new InferenceClient({
          ...options,
          maxRetries: 2,
        });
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
        maxRetries: 2,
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
        const completion = await chat.completions.create({
          ...CHAT_REQUEST,
          model: model.id,
        });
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
      maxRetries: 2,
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
  const completion = await chat.completions.create(request);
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

  const stream = await chat.completions.create({ ...request, stream: true });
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
