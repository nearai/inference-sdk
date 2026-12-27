import assert from 'node:assert/strict';
import { test } from 'node:test';
import type * as anthropic from '@anthropic-ai/sdk';
import { InferenceClient } from '@nearai/inference-sdk';
import { cases, requiredEnv, retryReceipt, selectedModels } from './helpers.ts';

const models = selectedModels('messages');
for (const { id: model, provider } of models) {
  const modes = provider === 'near' ? cases.pq_messages : cases.receipts;
  for (const { id, signing_algo: signingAlgo, ohttp } of modes) {
    test(`messages/${id}/${model}`, {
      timeout: 180_000,
    }, async (t) => {
      const apiKey = requiredEnv('NEARAI_API_KEY');
      const client = new InferenceClient({
        maxRetries: 2,
        apiKey,
        baseUrl: requiredEnv('NEARAI_BASE_URL'),
        ...(ohttp
          ? { ohttp: true as const, signingAlgo: 'ed25519' as const }
          : { signingAlgo }),
        e2ee: false,
      });
      const request: anthropic.Anthropic.MessageCreateParamsNonStreaming = {
        model,
        messages: [{ role: 'user', content: 'Reply with the word OK.' }],
        max_tokens: 256,
      };

      for (const stream of [false, true]) {
        let id: string;
        let text = '';
        if (stream) {
          const events = await client.messages.create(
            { ...request, stream: true },
            {
              signal: t.signal,
            },
          );
          let messageId: string | undefined;
          let stopped = false;
          let stopReason: string | null | undefined;
          for await (const event of events) {
            if (event.type === 'message_start') messageId = event.message.id;
            if (
              event.type === 'content_block_delta' &&
              event.delta.type === 'text_delta'
            )
              text += event.delta.text ?? '';
            if (event.type === 'message_delta')
              stopReason = event.delta.stop_reason;
            if (event.type === 'message_stop') stopped = true;
          }
          assert.ok(
            messageId && stopped,
            'SSE must reach message_stop and EOF',
          );
          assert.equal(stopReason, 'end_turn');
          id = messageId;
        } else {
          const message = await client.messages.create(request, {
            signal: t.signal,
          });
          assert.equal(message.type, 'message');
          assert.equal(message.stop_reason, 'end_turn');
          id = message.id;
          text = message.content
            .filter((block) => block.type === 'text')
            .map((block) => block.text)
            .join('');
        }
        assert.ok(
          id && text.trim(),
          'Expected a nonempty complete Messages answer',
        );
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const receipt = await Promise.race([
            retryReceipt(() => client.verifyResponse(id), t.signal),
            new Promise<never>((_, reject) => {
              timer = setTimeout(
                () => reject(new Error('Receipt deadline exceeded')),
                15_000,
              );
            }),
          ]);
          assert.equal(receipt.id, id);
          assert.equal(receipt.signatureKind, 'gateway');
          assert.equal(receipt.signature.signer.signingAlgo, signingAlgo);
        } finally {
          clearTimeout(timer);
        }
      }
    });
  }
}
