import assert from 'node:assert/strict';
import { test } from 'node:test';
import type * as openai from 'openai';
import { InferenceClient as GenericInferenceClient } from '../dist/index.js';
import type {
  AttestationVerificationResult,
  SigningAlgo,
  VerifiedCompletionResult,
} from '../dist/node.js';
import { InferenceClient } from '../dist/node.js';
import {
  cases,
  modelTestName,
  modelVerification,
  requiredEnv,
  retryReceipt,
  sameSigner,
  selectedModels,
} from './helpers.ts';

const BASE_URL = `${requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '')}/`;
const API_KEY = requiredEnv('NEARAI_API_KEY');
const MODELS = selectedModels('chat');
const primary = MODELS.find(({ provider }) => provider === 'near');
assert.ok(primary, 'Expected a NEAR model for the E2EE/OHTTP client cases');
const CHAT_REQUEST = {
  model: primary.id,
  messages: [{ role: 'user', content: 'Reply with the single word OK.' }],
  // Reasoning tokens share this budget; leave room for a visible answer.
  max_completion_tokens: 1024,
} satisfies openai.OpenAI.ChatCompletionCreateParamsNonStreaming;

assert.ok(
  MODELS.some((m) => m.provider === 'near' && m.ephemeral),
  'Expected a NEAR Chat model for ephemeral keys',
);
assert.ok(
  MODELS.some((m) => m.provider === 'near' && m.pq),
  'Expected a NEAR Chat model for post-quantum cases',
);
for (const { id: model, provider, ephemeral, pq, amd } of MODELS) {
  for (const mode of cases.chat) {
    if (amd && !mode.amd) continue;
    const postQuantum = isPostQuantum(mode.signing_algo);
    if (postQuantum && (!pq || provider !== 'near')) continue;
    if (mode.e2ee && provider !== 'near') continue;
    if (mode.model_key_mode && !ephemeral) continue;
    const expectsModel = provider === 'near' && (!postQuantum || mode.e2ee);
    const name = `chat/${mode.id}/${modelTestName(model, amd)}`;
    test(name, { timeout: 180_000 }, async () => {
      const inferenceClient = new InferenceClient({
        apiKey: API_KEY,
        baseUrl: BASE_URL,
        maxRetries: 2,
        e2ee: mode.e2ee,
        modelKeyMode: mode.model_key_mode,
        modelVerification: modelVerification(amd),
        ...(mode.version === undefined ? {} : { e2eeVersion: mode.version }),
        ...(mode.ohttp
          ? { ohttp: true as const, signingAlgo: mode.signing_algo }
          : { signingAlgo: mode.signing_algo }),
      });
      await verifyClientCompletions({
        inferenceClient,
        verifyFirst: mode.verify_first,
        modelKeyMode: mode.model_key_mode,
        expectsModel,
        tlsBinding: 'attested',
        model,
        amd,
        signingAlgo: mode.signing_algo,
        streaming: provider !== 'chutes',
        expectedSignatureKind: !expectsModel
          ? 'gateway'
          : (mode.version ?? 4) === 4 ||
              (model === primary.id &&
                mode.e2ee &&
                mode.signing_algo === 'ed25519' &&
                !mode.ohttp)
            ? 'provider_tee'
            : undefined,
      });
    });
  }
}

// The generic entry runs in Node without access to the peer TLS certificate.
for (const e2eeVersion of [3, 4] as const) {
  test(`browser-entry/chat/v${e2eeVersion}/${primary.id}`, {
    timeout: 180_000,
  }, async () => {
    const inferenceClient = new GenericInferenceClient({
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      maxRetries: 2,
      e2ee: true,
      e2eeVersion,
      signingAlgo: 'ed25519',
      modelVerification: modelVerification(primary.amd),
    });
    await verifyClientCompletions({
      inferenceClient,
      model: primary.id,
      amd: primary.amd,
      signingAlgo: 'ed25519',
      streaming: true,
      verifyFirst: true,
      expectsModel: true,
      tlsBinding: 'none',
      expectedSignatureKind: e2eeVersion === 4 ? 'provider_tee' : undefined,
    });
  });
}

function isPostQuantum(algorithm: SigningAlgo): boolean {
  return algorithm === 'ml-dsa-65' || algorithm === 'ml-dsa-87';
}

type VerifyClientCompletionsParams = {
  inferenceClient: Pick<InferenceClient, 'verify' | 'verifyResponse' | 'chat'>;
  verifyFirst: boolean;
  modelKeyMode?: 'ephemeral';
  expectsModel: boolean;
  tlsBinding: 'attested' | 'none';
  signingAlgo: SigningAlgo;
  streaming: boolean;
  model: string;
  amd?: boolean;
  expectedSignatureKind?: 'gateway' | 'provider_tee';
};

async function verifyClientCompletions({
  inferenceClient,
  verifyFirst,
  modelKeyMode,
  expectsModel,
  tlsBinding,
  signingAlgo,
  model,
  amd,
  streaming,
  expectedSignatureKind,
}: VerifyClientCompletionsParams): Promise<void> {
  const pq = isPostQuantum(signingAlgo);
  const encryptedPQ = pq && expectsModel;
  const ephemeral = encryptedPQ || modelKeyMode === 'ephemeral';
  let preflight = verifyFirst ? await inferenceClient.verify(model) : undefined;

  async function checkReceipt(id: string, stream: boolean): Promise<void> {
    const receipt = await retryReceipt(() =>
      inferenceClient.verifyResponse(id),
    );

    // A retry can replace the cached evidence even for the same signer.
    if (ephemeral || !preflight) {
      preflight = await inferenceClient.verify(model);
    }
    if (!stream || ephemeral) {
      assert.equal(preflight.gateway.tlsBinding.kind, tlsBinding);
      if (pq) {
        assert.equal(preflight.gateway.signer.signingAlgo, signingAlgo);
        assert.ok(preflight.gateway.report.signingPublicKey);
      }
      if (encryptedPQ) {
        assert.equal(preflight.models.length, 1);
      } else {
        assert.equal(preflight.models.length > 0, expectsModel);
      }
      for (const report of preflight.models) {
        assert.equal(report.gpuEvidence, 'verified');
        if (amd) {
          assert.equal(
            report.deployment.runtimeMeasurements.snpLaunchMeasurement?.length,
            96,
          );
        }
        if (ephemeral) {
          assert.equal(report.report.keyMode, 'ephemeral');
          assert.equal(report.report.modelName, model);
          assert.equal(report.signer.signingAlgo, signingAlgo);
          assert.ok(report.signingPublicKey);
        }
        if (encryptedPQ) {
          assert.ok(report.report.encryptionPublicKey);
          assert.ok(report.modelKeyId);
        }
      }
      const again = await inferenceClient.verify(model);
      assert.deepEqual(again.gateway, preflight.gateway);
      assert.deepEqual(again.models, preflight.models);
      if (!encryptedPQ) assert.equal(again.verifiedAt, preflight.verifiedAt);
    }

    assert.deepEqual(await inferenceClient.verifyResponse(id), receipt);
    assert.equal(receipt.id, id);
    assert.equal(receipt.signature.signer.signingAlgo, signingAlgo);
    assertReceiptEvidence(receipt, preflight, ephemeral);
    if (pq && !expectsModel) {
      assert.ok(sameSigner(receipt.signature.signer, preflight.gateway.signer));
    }
    if (expectedSignatureKind) {
      assert.equal(receipt.signatureKind, expectedSignatureKind);
      assert.equal(receipt.signature.kind, expectedSignatureKind);
    }
  }

  const request = { ...CHAT_REQUEST, model };
  const completion = await inferenceClient.chat.completions.create(request);
  assert.ok(completion.id);
  assert.equal(completion.choices[0]?.finish_reason, 'stop');
  assert.ok(completion.choices[0]?.message.content?.trim());
  await checkReceipt(completion.id, false);

  if (!streaming) return;
  const stream = await inferenceClient.chat.completions.create({
    ...request,
    stream: true,
  });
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
  await checkReceipt(completionId, true);
}

function assertReceiptEvidence(
  receipt: VerifiedCompletionResult,
  preflight: AttestationVerificationResult,
  ephemeral: boolean,
): void {
  if (receipt.signatureKind === 'provider_tee') {
    const selected = preflight.models.find(
      (report) =>
        report.signer.signingAlgo === receipt.signature.signer.signingAlgo &&
        report.signingPublicKey !== undefined &&
        (!ephemeral || sameSigner(report.signer, receipt.signature.signer)),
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
