import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  type AttestationVerificationResult,
  InferenceClient,
  type SigningAlgo,
  type VerifiedCompletionResult,
} from '@nearai/inference-sdk';
import { InferenceClient as BrowserInferenceClient } from '@nearai/inference-sdk/browser';
import type * as openai from 'openai';
import {
  cases,
  requiredEnv,
  retryReceipt,
  sameSigner,
  selectedModels,
} from './helpers.ts';

const BASE_URL = `${requiredEnv('NEARAI_BASE_URL').replace(/\/+$/, '')}/`;
const API_KEY = requiredEnv('NEARAI_API_KEY');
const MODELS = selectedModels('chat');
const MODEL = MODELS.find(({ provider }) => provider === 'near')?.id;
assert.ok(MODEL, 'Expected a NEAR model for the E2EE/OHTTP client cases');
const NEAR_MODEL_VERIFICATION = {
  policy: { gpuEvidence: 'required' },
} as const;
const CHAT_REQUEST = {
  model: MODEL,
  messages: [{ role: 'user', content: 'Reply with the single word OK.' }],
  // Reasoning tokens share this budget; leave room for a visible answer.
  max_completion_tokens: 1024,
} satisfies openai.OpenAI.ChatCompletionCreateParamsNonStreaming;

assert.ok(
  MODELS.some((m) => m.pq && m.provider === 'near'),
  'Expected a NEAR Chat model for PQ',
);
for (const { id: model, provider, amd, ephemeral, pq } of MODELS) {
  for (const mode of cases.chat) {
    const postQuantum = mode.signing_algo.startsWith('ml-dsa-');
    if (postQuantum && (!pq || provider !== 'near')) continue;
    const expectsModel = provider === 'near' && (!postQuantum || mode.e2ee);
    if (mode.e2ee && provider !== 'near') continue;
    if (mode.model_key_mode && !ephemeral) continue;
    test(`chat/${mode.id}/${model}`, { timeout: 180_000 }, async () => {
      const inferenceClient = new InferenceClient({
        apiKey: API_KEY,
        baseUrl: BASE_URL,
        maxRetries: 2,
        e2ee: mode.e2ee,
        modelKeyMode: mode.model_key_mode,
        modelVerification: expectsModel ? NEAR_MODEL_VERIFICATION : undefined,
        ...(mode.version === undefined ? {} : { e2eeVersion: mode.version }),
        ...(mode.ohttp
          ? { ohttp: true as const, signingAlgo: mode.signing_algo }
          : { signingAlgo: mode.signing_algo }),
      });
      await verifyClientCompletions({
        inferenceClient,
        verifyFirst: mode.verify_first,
        amd,
        modelKeyMode:
          postQuantum && mode.e2ee ? 'ephemeral' : mode.model_key_mode,
        expectsModel,
        tlsBinding: 'attested',
        model,
        signingAlgo: mode.signing_algo,
        streaming: provider !== 'chutes',
        expectedSignatureKind: !expectsModel
          ? 'gateway'
          : (mode.version ?? 4) === 4 ||
              (model === MODEL &&
                mode.e2ee &&
                mode.signing_algo === 'ed25519' &&
                !mode.ohttp)
            ? 'provider_tee'
            : undefined,
      });
    });
  }
}

for (const e2eeVersion of [3, 4] as const) {
  test(`browser-entry/chat/v${e2eeVersion}/${MODEL}`, {
    timeout: 180_000,
  }, async () => {
    const inferenceClient = new BrowserInferenceClient({
      apiKey: API_KEY,
      baseUrl: BASE_URL,
      maxRetries: 2,
      e2ee: true,
      e2eeVersion,
      modelVerification: NEAR_MODEL_VERIFICATION,
      signingAlgo: 'ed25519',
    });
    await verifyClientCompletions({
      inferenceClient,
      model: CHAT_REQUEST.model,
      signingAlgo: 'ed25519',
      streaming: true,
      verifyFirst: true,
      expectsModel: true,
      tlsBinding: 'none',
      expectedSignatureKind: e2eeVersion === 4 ? 'provider_tee' : undefined,
    });
  });
}

type VerifyClientCompletionsParams = {
  inferenceClient: Pick<
    InferenceClient,
    'verifyDeployment' | 'verifyResponse' | 'chat'
  >;
  verifyFirst: boolean;
  amd?: boolean;
  modelKeyMode?: 'ephemeral';
  expectsModel: boolean;
  tlsBinding: 'attested' | 'none';
  signingAlgo: SigningAlgo;
  streaming: boolean;
  model: string;
  expectedSignatureKind?: 'gateway' | 'provider_tee';
};

async function verifyClientCompletions({
  inferenceClient,
  verifyFirst,
  amd,
  modelKeyMode,
  expectsModel,
  tlsBinding,
  signingAlgo,
  model,
  streaming,
  expectedSignatureKind,
}: VerifyClientCompletionsParams): Promise<void> {
  const explicit = verifyFirst
    ? await inferenceClient.verifyDeployment(model)
    : undefined;
  const request = { ...CHAT_REQUEST, model };
  const completion = await inferenceClient.chat.completions.create(request);
  assert.ok(completion.id);
  assert.equal(completion.choices[0]?.finish_reason, 'stop');
  assert.ok(completion.choices[0]?.message.content?.trim());
  const verify = (id: string) => {
    const lookup = () => inferenceClient.verifyResponse(id);
    return signingAlgo.startsWith('ml-dsa-') && modelKeyMode === 'ephemeral'
      ? lookup()
      : retryReceipt(lookup);
  };
  const verified = await verify(completion.id);
  const deployment =
    (modelKeyMode ? undefined : explicit) ??
    (await inferenceClient.verifyDeployment(model));
  assert.equal(deployment.gateway.tlsBinding.kind, tlsBinding);
  assert.equal(deployment.models.length > 0, expectsModel);
  if (signingAlgo.startsWith('ml-dsa-')) {
    assert.equal(deployment.gateway.signer.signingAlgo, signingAlgo);
    assert.ok(deployment.gateway.report.signingPublicKey);
    if (expectsModel) {
      assert.equal(deployment.models.length, 1);
      assert.ok(deployment.models[0].modelKeyId);
      assert.ok(deployment.models[0].report.encryptionPublicKey);
    }
  }
  for (const report of deployment.models) {
    assert.equal(report.gpuEvidence, 'verified');
    if (amd) {
      assert.match(
        report.deployment.runtimeMeasurements.snpLaunchMeasurement ?? '',
        /^[0-9a-fA-F]{96}$/,
      );
    }
    if (modelKeyMode === 'ephemeral') {
      assert.equal(report.report.keyMode, 'ephemeral');
      assert.equal(report.report.modelName, model);
      assert.equal(report.signer.signingAlgo, signingAlgo);
      assert.ok(report.signingPublicKey);
    }
  }
  assert.deepEqual(await inferenceClient.verifyDeployment(model), deployment);
  assert.deepEqual(
    await inferenceClient.verifyResponse(completion.id),
    verified,
  );
  assert.equal(verified.id, completion.id);
  assert.equal(verified.signature.signer.signingAlgo, signingAlgo);
  assertReceiptEvidence(verified, deployment, modelKeyMode);
  if (expectedSignatureKind) {
    assert.equal(verified.signature.kind, expectedSignatureKind);
  }

  if (!streaming) return;
  const stream = await inferenceClient.chat.completions.create({
    ...request,
    stream: true,
  });
  let completionId: string | undefined;
  let content = '';
  let finishReason: string | undefined;
  for await (const chunk of stream) {
    if (chunk.id?.trim()) {
      if (completionId !== undefined) assert.equal(chunk.id, completionId);
      completionId = chunk.id;
    }
    content += chunk.choices[0]?.delta.content ?? '';
    const reason = chunk.choices[0]?.finish_reason;
    if (reason != null) finishReason = reason;
  }
  assert.ok(completionId, 'SSE must contain a completion ID');
  assert.equal(finishReason, 'stop', 'SSE must complete without truncation');
  assert.ok(content.trim(), 'Expected non-empty Chat content');
  const streamedId = completionId;
  const verifiedStream = await verify(streamedId);
  assert.deepEqual(
    await inferenceClient.verifyResponse(streamedId),
    verifiedStream,
  );
  assert.equal(verifiedStream.id, streamedId);
  assert.equal(verifiedStream.signature.signer.signingAlgo, signingAlgo);
  assertReceiptEvidence(
    verifiedStream,
    modelKeyMode ? await inferenceClient.verifyDeployment(model) : deployment,
    modelKeyMode,
  );
  if (expectedSignatureKind) {
    assert.equal(verifiedStream.signature.kind, expectedSignatureKind);
  }
}

function assertReceiptEvidence(
  receipt: VerifiedCompletionResult,
  deployment: AttestationVerificationResult,
  modelKeyMode?: 'ephemeral',
): void {
  if (receipt.signatureKind === 'provider_tee') {
    const signer = receipt.signature.signer;
    if (!modelKeyMode) {
      const first = deployment.models.find(
        (report) =>
          report.signer.signingAlgo === signer.signingAlgo &&
          report.signingPublicKey,
      );
      assert.ok(first && sameSigner(signer, first.signer));
    }
    const expected = deployment.models.filter((report) =>
      sameSigner(report.signer, signer),
    );
    assert.ok(expected.length > 0);
    assert.deepEqual(receipt.attestations, expected);
  } else {
    assert.deepEqual(receipt.attestation, deployment.gateway);
    assert.equal('attestations' in receipt, false);
  }
}
