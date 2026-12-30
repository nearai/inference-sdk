import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import ed2curve from 'ed2curve';
import nacl from 'tweetnacl';
import { InferenceClient } from '../src';
import {
  decryptE2eeBytesWithSharedSecret,
  type E2eeClientKeyPair,
  encryptE2eeSymmetric,
} from '../src/core/e2ee';
import {
  prepareE2eeChatRequest,
  prepareE2eeV4Request,
} from '../src/core/e2ee-request';
import {
  buildE2eeV4RequestAad,
  buildE2eeV4ResponseAad,
  decodeE2eeV4RequestFrame,
  decodeE2eeV4ResponseFrame,
  decryptE2eeV4Payload,
  deriveE2eeV4ResponseKey,
  E2EE_V4_FRAME_KIND_RESPONSE,
  E2EE_V4_FRAME_KIND_STREAM_ABORT,
  E2EE_V4_FRAME_KIND_STREAM_END,
  E2EE_V4_FRAME_KIND_STREAM_EVENT,
  E2EE_V4_REQUEST_MIN_PAD_BLOCK,
  E2EE_V4_RESPONSE_MIN_PAD_BLOCK,
  type E2eeV4FrameKind,
  encodeE2eeV4RequestFrame,
  encodeE2eeV4ResponseFrame,
  encryptE2eeV4Blob,
  paddedFrameLen,
  padmeLen,
} from '../src/core/e2ee-v4';
import type { SecureChatJsonObject } from '../src/types/inference-client';
import { ApiError, VerificationError } from '../src/utils/errors';
import { getSseRecordData, takeCompleteSseRecords } from '../src/utils/sse';

type PadmeCase = {
  input: number;
  padme: number;
  req_padded: number;
  resp_padded: number;
};

type FrameVector = {
  frame_kind: E2eeV4FrameKind;
  chunk_seq: number;
  is_final: boolean;
  response_key_hex?: string;
  aad_hex: string;
  plaintext: SecureChatJsonObject;
  ciphertext_hex: string;
};

type SuiteVector = {
  signing_algo: 'ecdsa' | 'ed25519';
  suite_id: number;
  model_private_key_hex: string;
  model_public_key_hex: string;
  client_private_key_hex: string;
  client_public_key_header_hex: string;
  canonical_reply_public_key_hex: string;
  endpoint_path: string;
  model: string;
  unix_secs: number;
  request_nonce_hex: string;
  response_salt_hex: string;
  request: {
    stream: boolean;
    inner_json: SecureChatJsonObject;
    aad_hex: string;
    shared_secret_hex: string;
    ciphertext_hex: string;
  };
  json_response: FrameVector;
  stream_request: {
    stream: boolean;
    inner_json: SecureChatJsonObject;
    aad_hex: string;
    shared_secret_hex: string;
    ciphertext_hex: string;
  };
  sse: {
    response_key_hex: string;
    events: FrameVector[];
    end: FrameVector;
    abort: FrameVector;
  };
};

const fixture = JSON.parse(
  readFileSync(resolve(__dirname, '../../test-fixtures/e2ee-v4.json'), 'utf8'),
) as {
  version: number;
  padme_cases: PadmeCase[];
  non_contributory_x25519_pub_hex: string;
  suites: Record<'ecdsa' | 'ed25519', SuiteVector>;
};

const suiteVectors: SuiteVector[] = [
  fixture.suites.ecdsa,
  fixture.suites.ed25519,
];

function keyPairFromSecret(
  signingAlgo: 'ecdsa' | 'ed25519',
  secretHex: string,
  publicKeyHex: string,
): E2eeClientKeyPair {
  if (signingAlgo === 'ecdsa') {
    return {
      signingAlgo: 'ecdsa',
      publicKey: publicKeyHex,
      privateKey: `0x${secretHex}`,
    };
  }
  const seed = Buffer.from(secretHex, 'hex');
  const x25519SecretKey = ed2curve.convertSecretKey(
    nacl.sign.keyPair.fromSeed(seed).secretKey,
  );
  if (x25519SecretKey === null) {
    throw new Error('Failed to convert Ed25519 seed to X25519 secret');
  }
  return {
    signingAlgo: 'ed25519',
    publicKey: publicKeyHex,
    x25519SecretKey,
  };
}

describe('E2EE v4 Padme bucket vectors and framing', () => {
  it('matches all cross-language Padme lengths', () => {
    for (const pv of fixture.padme_cases) {
      expect(padmeLen(pv.input)).toBe(pv.padme);
      expect(paddedFrameLen(pv.input, E2EE_V4_REQUEST_MIN_PAD_BLOCK)).toBe(
        pv.req_padded,
      );
      expect(paddedFrameLen(pv.input, E2EE_V4_RESPONSE_MIN_PAD_BLOCK)).toBe(
        pv.resp_padded,
      );
    }
  });

  it('rejects non-zero trailing padding and non-canonical Padme lengths', () => {
    const nonce = new Uint8Array(16).fill(0xaa);
    const reqFrame = encodeE2eeV4RequestFrame({
      clientUnixSecs: 1_700_000_000,
      requestNonce: nonce,
      innerJsonBytes: Buffer.from('{"model":"m"}'),
    });
    const badReqPad = new Uint8Array(reqFrame);
    badReqPad[badReqPad.length - 1] = 1;
    expect(() => decodeE2eeV4RequestFrame(badReqPad)).toThrow(
      VerificationError,
    );

    // Extra trailing zero byte violates canonical Padme bucket length.
    const badReqLen = new Uint8Array(reqFrame.length + 1);
    badReqLen.set(reqFrame);
    expect(() => decodeE2eeV4RequestFrame(badReqLen)).toThrow(
      VerificationError,
    );

    const respFrame = encodeE2eeV4ResponseFrame(Buffer.from('{}'));
    const badRespPad = new Uint8Array(respFrame);
    badRespPad[badRespPad.length - 1] = 1;
    expect(() =>
      decodeE2eeV4ResponseFrame(badRespPad, 'encrypted_end'),
    ).toThrow(VerificationError);

    const badRespLen = new Uint8Array(respFrame.length + 1);
    badRespLen.set(respFrame);
    expect(() =>
      decodeE2eeV4ResponseFrame(badRespLen, 'encrypted_end'),
    ).toThrow(VerificationError);
  });

  it('rejects non-contributory all-zero X25519 ephemeral public key', () => {
    const edSuite = fixture.suites.ed25519;
    const modelPair = keyPairFromSecret(
      'ed25519',
      edSuite.model_private_key_hex,
      edSuite.model_public_key_hex,
    );
    // 32B all-zero eph pub + 24B nonce + 16B tag
    const badCiphertext =
      fixture.non_contributory_x25519_pub_hex +
      '01'.repeat(24) +
      '02'.repeat(16);
    expect(() =>
      decryptE2eeBytesWithSharedSecret({
        ciphertext: badCiphertext,
        clientKeyPair: modelPair,
        field: 'encrypted_request',
      }),
    ).toThrow(VerificationError);
  });

  it('strictly validates e2ee version input', async () => {
    const edSuite = fixture.suites.ed25519;
    const req = new Request('https://example.test/v1/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'm', messages: [] }),
    });
    await expect(
      prepareE2eeChatRequest({
        request: req,
        modelKey: {
          signingAlgo: 'ed25519',
          publicKey: edSuite.model_public_key_hex,
        },
        version: '4' as unknown as 4,
      }),
    ).rejects.toMatchObject({
      failure: { code: 'api.invalid_input', details: { field: 'version' } },
    });

    // Explicit endpointPath must be validated against the allowlist.
    await expect(
      prepareE2eeV4Request({
        request: new Request('https://example.test/v1/chat/completions', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ model: 'm', messages: [] }),
        }),
        modelKey: {
          signingAlgo: 'ed25519',
          publicKey: edSuite.model_public_key_hex,
        },
        endpointPath: '/v1/not-supported' as unknown as '/v1/chat/completions',
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'endpointPath' },
      },
    });

    // Explicit e2eeVersion: null must reject instead of using the default.
    expect(
      () =>
        new InferenceClient({
          e2ee: true,
          e2eeVersion: null as unknown as 3,
        }),
    ).toThrow(ApiError);
  });
});

describe.each(suiteVectors)('v4 $signing_algo shared vectors', (suite) => {
  const modelPair = keyPairFromSecret(
    suite.signing_algo,
    suite.model_private_key_hex,
    suite.model_public_key_hex,
  );
  const replyKey = {
    signingAlgo: suite.signing_algo,
    publicKey: suite.client_public_key_header_hex,
  } as const;
  const requestNonce = Buffer.from(suite.request_nonce_hex, 'hex');
  const responseSalt = Buffer.from(suite.response_salt_hex, 'hex');

  it('matches non-streaming request and json_response vectors', () => {
    const reqAad = buildE2eeV4RequestAad({
      replyKey,
      endpointPath: suite.endpoint_path,
      outerModel: suite.model,
      outerStream: suite.request.stream,
    });
    expect(Buffer.from(reqAad).toString('hex')).toBe(suite.request.aad_hex);

    const { plaintext: reqFrame, sharedSecret } =
      decryptE2eeBytesWithSharedSecret({
        ciphertext: suite.request.ciphertext_hex,
        clientKeyPair: modelPair,
        field: 'encrypted_request',
        associatedData: reqAad,
      });
    expect(Buffer.from(sharedSecret).toString('hex')).toBe(
      suite.request.shared_secret_hex,
    );
    const decoded = decodeE2eeV4RequestFrame(reqFrame);
    expect(decoded.clientUnixSecs).toBe(BigInt(suite.unix_secs));
    expect(Buffer.from(decoded.requestNonce).toString('hex')).toBe(
      suite.request_nonce_hex,
    );
    expect(
      JSON.parse(Buffer.from(decoded.innerJsonBytes).toString('utf8')),
    ).toEqual(suite.request.inner_json);

    const respKey = deriveE2eeV4ResponseKey({
      sharedSecret,
      responseSalt,
      replyKey,
      requestNonce,
    });
    expect(Buffer.from(respKey).toString('hex')).toBe(
      suite.json_response.response_key_hex,
    );
    const respAad = buildE2eeV4ResponseAad({
      replyKey,
      requestNonce,
      responseSalt,
      endpointPath: suite.endpoint_path,
      outerStream: false,
      frameKind: suite.json_response.frame_kind,
      chunkSeq: suite.json_response.chunk_seq,
      isFinal: suite.json_response.is_final,
    });
    expect(Buffer.from(respAad).toString('hex')).toBe(
      suite.json_response.aad_hex,
    );

    const { payload } = decryptE2eeV4Payload({
      ciphertext: suite.json_response.ciphertext_hex,
      replyKey,
      requestSharedSecret: sharedSecret,
      requestNonce,
      endpointPath: suite.endpoint_path,
      outerStream: false,
      frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
      chunkSeq: 0,
      isFinal: true,
      field: 'encrypted_response',
    });
    expect(payload).toEqual(suite.json_response.plaintext);

    // Tampering any AAD parameter must fail authentication.
    expect(() =>
      decryptE2eeV4Payload({
        ciphertext: suite.json_response.ciphertext_hex,
        replyKey,
        requestSharedSecret: sharedSecret,
        requestNonce,
        endpointPath: '/v1/embeddings',
        outerStream: false,
        frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
        chunkSeq: 0,
        isFinal: true,
        field: 'encrypted_response',
      }),
    ).toThrow(VerificationError);
    expect(() =>
      decryptE2eeV4Payload({
        ciphertext: suite.json_response.ciphertext_hex,
        replyKey,
        requestSharedSecret: sharedSecret,
        requestNonce,
        endpointPath: suite.endpoint_path,
        outerStream: true,
        frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
        chunkSeq: 0,
        isFinal: true,
        field: 'encrypted_response',
      }),
    ).toThrow(VerificationError);
    expect(() =>
      decryptE2eeV4Payload({
        ciphertext: suite.json_response.ciphertext_hex,
        replyKey,
        requestSharedSecret: sharedSecret,
        requestNonce,
        endpointPath: suite.endpoint_path,
        outerStream: false,
        frameKind: E2EE_V4_FRAME_KIND_STREAM_EVENT,
        chunkSeq: 0,
        isFinal: true,
        field: 'encrypted_response',
      }),
    ).toThrow(VerificationError);
  });

  it('matches streaming request and SSE event/end/abort vectors', () => {
    const streamAad = buildE2eeV4RequestAad({
      replyKey,
      endpointPath: suite.endpoint_path,
      outerModel: suite.model,
      outerStream: true,
    });
    expect(Buffer.from(streamAad).toString('hex')).toBe(
      suite.stream_request.aad_hex,
    );

    const { sharedSecret } = decryptE2eeBytesWithSharedSecret({
      ciphertext: suite.stream_request.ciphertext_hex,
      clientKeyPair: modelPair,
      field: 'encrypted_request',
      associatedData: streamAad,
    });
    expect(Buffer.from(sharedSecret).toString('hex')).toBe(
      suite.stream_request.shared_secret_hex,
    );
    expect(
      Buffer.from(
        deriveE2eeV4ResponseKey({
          sharedSecret,
          responseSalt,
          replyKey,
          requestNonce,
        }),
      ).toString('hex'),
    ).toBe(suite.sse.response_key_hex);

    for (const fv of [...suite.sse.events, suite.sse.end, suite.sse.abort]) {
      const aad = buildE2eeV4ResponseAad({
        replyKey,
        requestNonce,
        responseSalt,
        endpointPath: suite.endpoint_path,
        outerStream: true,
        frameKind: fv.frame_kind,
        chunkSeq: fv.chunk_seq,
        isFinal: fv.is_final,
      });
      expect(Buffer.from(aad).toString('hex')).toBe(fv.aad_hex);

      const { payload } = decryptE2eeV4Payload({
        ciphertext: fv.ciphertext_hex,
        replyKey,
        requestSharedSecret: sharedSecret,
        requestNonce,
        endpointPath: suite.endpoint_path,
        outerStream: true,
        frameKind: fv.frame_kind,
        chunkSeq: fv.chunk_seq,
        isFinal: fv.is_final,
        field: 'sse_frame',
        expectedResponseSalt: responseSalt,
      });
      expect(payload).toEqual(fv.plaintext);
    }
  });

  it('round-trips v4 JSON, SSE, passthrough, and rejects malicious responses', async () => {
    const modelKey = {
      signingAlgo: suite.signing_algo,
      publicKey: suite.model_public_key_hex,
    } as const;

    // 1. Non-streaming chat completion round-trip with stream: null accepted as false
    const jsonReq = new Request('https://example.test/v1/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'test-model',
        stream: null,
        messages: [{ role: 'user', content: 'secret prompt' }],
        tools: [{ type: 'web_context_search' }],
      }),
    });
    const preparedJson = await prepareE2eeChatRequest({
      request: jsonReq,
      modelKey,
      version: 4,
    });
    expect(preparedJson.request.headers.get('x-encryption-version')).toBe('4');
    expect(preparedJson.request.headers.get('x-encrypt-all-fields')).toBeNull();
    const wireJson = (await preparedJson.request.json()) as Record<
      string,
      unknown
    >;
    expect(Object.keys(wireJson).sort()).toEqual([
      'encrypted_request',
      'model',
      'stream',
    ]);
    expect(wireJson.stream).toBe(false);
    const jsonReplyPub = preparedJson.request.headers.get('x-client-pub-key');
    expect(jsonReplyPub).not.toBeNull();
    const jsonReplyKey = {
      signingAlgo: suite.signing_algo,
      publicKey: jsonReplyPub ?? '',
    } as const;
    const decJsonReq = decryptE2eeBytesWithSharedSecret({
      ciphertext: wireJson.encrypted_request as string,
      clientKeyPair: modelPair,
      field: 'encrypted_request',
      associatedData: buildE2eeV4RequestAad({
        replyKey: jsonReplyKey,
        endpointPath: '/v1/chat/completions',
        outerModel: 'test-model',
        outerStream: false,
      }),
    });
    const decodedJsonFrame = decodeE2eeV4RequestFrame(decJsonReq.plaintext);
    const innerJsonReq = JSON.parse(
      Buffer.from(decodedJsonFrame.innerJsonBytes).toString('utf8'),
    ) as Record<string, unknown>;
    expect(innerJsonReq.tools).toEqual([{ type: 'web_context_search' }]);

    const authInnerResponse: SecureChatJsonObject = {
      id: 'chatcmpl-real',
      object: 'chat.completion',
      created: 123,
      model: 'test-model',
      choices: [
        {
          index: 0,
          finish_reason: 'stop',
          message: { role: 'assistant', content: 'secret reply' },
          logprobs: { content: [{ token: 'secret', logprob: -0.1 }] },
        },
      ],
      usage: { prompt_tokens: 2, completion_tokens: 3, total_tokens: 5 },
    };
    const jsonSalt = nacl.randomBytes(16);
    const encResp = encryptE2eeV4Blob({
      payload: authInnerResponse,
      replyKey: jsonReplyKey,
      requestSharedSecret: decJsonReq.sharedSecret,
      requestNonce: decodedJsonFrame.requestNonce,
      responseSalt: jsonSalt,
      endpointPath: '/v1/chat/completions',
      outerStream: false,
      frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
      chunkSeq: 0,
      isFinal: true,
    });

    // Allowed outer metadata must NOT leak into the returned object; matching id succeeds.
    const decryptedJsonResp = await preparedJson.decryptResponse(
      new Response(
        JSON.stringify({
          id: 'chatcmpl-real',
          model: 'outer-model-override',
          created: 999,
          usage: { total_tokens: 999 },
          service_tier: null,
          encrypted_response: encResp,
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        },
      ),
    );
    expect(await decryptedJsonResp.json()).toEqual(authInnerResponse);

    // Omitted outer id also succeeds.
    const decryptedOmittedId = await preparedJson.decryptResponse(
      new Response(
        JSON.stringify({
          encrypted_response: encResp,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );
    expect(await decryptedOmittedId.json()).toEqual(authInnerResponse);

    // Malicious JSON responses must fail closed.
    for (const badBody of [
      // Plaintext choices injection alongside encrypted_response
      { encrypted_response: encResp, choices: [{ index: 0 }] },
      // Plaintext choices array without encrypted_response
      { choices: [{ index: 0, message: { content: 'forged' } }] },
      // Unauthenticated error key
      { encrypted_response: encResp, error: { message: 'forged' } },
      // Missing encrypted_response
      { id: 'chatcmpl-real' },
      // Mismatched outer id != inner id
      { id: 'tampered-outer-id', encrypted_response: encResp },
      { id: '', encrypted_response: encResp },
      { created: 'yesterday', encrypted_response: encResp },
      { usage: [], encrypted_response: encResp },
      // Unknown outer field
      { untrusted_extra: 'evil', encrypted_response: encResp },
    ]) {
      await expect(
        preparedJson.decryptResponse(
          new Response(JSON.stringify(badBody), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        ),
      ).rejects.toMatchObject({ failure: { code: 'e2ee.decryption_failed' } });
    }

    // Unexpected content-type (SSE or non-JSON) on a non-streaming request must fail closed.
    for (const badCt of [
      'text/event-stream',
      'text/plain',
      'application/json-evil',
    ]) {
      await expect(
        preparedJson.decryptResponse(
          new Response(JSON.stringify({ encrypted_response: encResp }), {
            status: 200,
            headers: { 'content-type': badCt },
          }),
        ),
      ).rejects.toThrow(VerificationError);
    }

    // 2. Streaming SSE round-trip + malicious stream tests
    const sseReq = new Request('https://example.test/v1/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'test-model',
        stream: true,
        messages: [{ role: 'user', content: 'stream me' }],
      }),
    });
    const preparedSse = await prepareE2eeChatRequest({
      request: sseReq,
      modelKey,
      version: 4,
    });
    const wireSse = (await preparedSse.request.json()) as Record<
      string,
      unknown
    >;
    const sseReplyPub = preparedSse.request.headers.get('x-client-pub-key');
    const sseReplyKey = {
      signingAlgo: suite.signing_algo,
      publicKey: sseReplyPub ?? '',
    } as const;
    const decSseReq = decryptE2eeBytesWithSharedSecret({
      ciphertext: wireSse.encrypted_request as string,
      clientKeyPair: modelPair,
      field: 'encrypted_request',
      associatedData: buildE2eeV4RequestAad({
        replyKey: sseReplyKey,
        endpointPath: '/v1/chat/completions',
        outerModel: 'test-model',
        outerStream: true,
      }),
    });
    const decodedSseFrame = decodeE2eeV4RequestFrame(decSseReq.plaintext);
    const sseSalt = nacl.randomBytes(16);

    const encSse = (
      payload: SecureChatJsonObject,
      frameKind: E2eeV4FrameKind,
      chunkSeq: number,
      isFinal: boolean,
      salt: Uint8Array = sseSalt,
    ): string =>
      encryptE2eeV4Blob({
        payload,
        replyKey: sseReplyKey,
        requestSharedSecret: decSseReq.sharedSecret,
        requestNonce: decodedSseFrame.requestNonce,
        responseSalt: salt,
        endpointPath: '/v1/chat/completions',
        outerStream: true,
        frameKind,
        chunkSeq,
        isFinal,
      });

    const ev0 = encSse(
      {
        id: 'c1',
        object: 'chat.completion.chunk',
        created: 1,
        model: 'test-model',
        choices: [
          {
            index: 0,
            delta: { role: 'assistant', content: 'Hi' },
            finish_reason: null,
          },
        ],
      },
      E2EE_V4_FRAME_KIND_STREAM_EVENT,
      0,
      false,
    );
    const ev1 = encSse(
      {
        id: 'c1',
        object: 'chat.completion.chunk',
        created: 1,
        model: 'test-model',
        choices: [
          {
            index: 0,
            delta: { content: ' there' },
            finish_reason: 'stop',
          },
        ],
      },
      E2EE_V4_FRAME_KIND_STREAM_EVENT,
      1,
      false,
    );
    const end1 = encSse(
      { chunk_count: 1 },
      E2EE_V4_FRAME_KIND_STREAM_END,
      1,
      true,
    );
    const end2 = encSse(
      { chunk_count: 2 },
      E2EE_V4_FRAME_KIND_STREAM_END,
      2,
      true,
    );

    // Multi-event SSE stream must re-parse into distinct SSE records + [DONE].
    const fullSse =
      ': keep-alive\n\n' +
      `data: ${JSON.stringify({ id: 'c1', model: 'outer-model', encrypted_event: ev0 })}\n\n` +
      `data: ${JSON.stringify({ encrypted_event: ev1 })}\n\n` +
      `data: ${JSON.stringify({ id: 'c1', encrypted_end: end2 })}\n\n` +
      'data: [DONE]\n\n';
    const decryptedSse = await preparedSse.decryptResponse(
      new Response(fullSse, {
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
      }),
    );
    const sseText = await decryptedSse.text();
    const reparsed = takeCompleteSseRecords(sseText, true);
    expect(reparsed.pending).toBe('');
    const reparsedData = reparsed.records.map((r) => getSseRecordData(r.value));
    expect(reparsedData).toHaveLength(3);
    expect(JSON.parse(reparsedData[0] ?? '')).toMatchObject({
      id: 'c1',
      model: 'test-model',
    });
    expect(JSON.parse(reparsedData[1] ?? '')).toMatchObject({
      id: 'c1',
      choices: [{ delta: { content: ' there' } }],
    });
    expect(reparsedData[2]).toBe('[DONE]');
    expect(sseText).not.toContain('outer-model');
    expect(sseText).not.toContain('encrypted_end');

    // Unexpected content-type (including SSE prefix spoof) on a streaming request must fail closed.
    for (const badCt of ['application/json', 'text/event-stream-evil']) {
      await expect(
        preparedSse.decryptResponse(
          new Response(JSON.stringify({ encrypted_response: encResp }), {
            status: 200,
            headers: { 'content-type': badCt },
          }),
        ),
      ).rejects.toThrow(VerificationError);
    }

    // Helper to encrypt raw JSON text directly (for testing exact integer tokens like 1.0).
    const encRawSse = (
      rawJson: string,
      frameKind: E2eeV4FrameKind,
      chunkSeq: number,
      isFinal: boolean,
    ): string => {
      const respKey = deriveE2eeV4ResponseKey({
        sharedSecret: decSseReq.sharedSecret,
        responseSalt: sseSalt,
        replyKey: sseReplyKey,
        requestNonce: decodedSseFrame.requestNonce,
      });
      const aad = buildE2eeV4ResponseAad({
        replyKey: sseReplyKey,
        requestNonce: decodedSseFrame.requestNonce,
        responseSalt: sseSalt,
        endpointPath: '/v1/chat/completions',
        outerStream: true,
        frameKind,
        chunkSeq,
        isFinal,
      });
      const frame = encodeE2eeV4ResponseFrame(
        new TextEncoder().encode(rawJson),
      );
      const enc = encryptE2eeSymmetric({
        signingAlgo: sseReplyKey.signingAlgo,
        key: respKey,
        plaintext: frame,
        associatedData: aad,
      });
      return Buffer.concat([
        Buffer.from(sseSalt),
        Buffer.from(enc.nonce),
        Buffer.from(enc.ciphertextWithTag),
      ]).toString('hex');
    };

    // Truncated / malformed / tampered streams must fail closed with VerificationError.
    for (const badSse of [
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: [DONE]\n\n`,
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\n`,
      // Missing [DONE] after encrypted_end
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\n`,
      // Trailing non-whitespace after [DONE] (held until EOF)
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\ndata: [DONE]\n\ntrailing garbage`,
      // Mismatched outer id != inner id on event
      `data: ${JSON.stringify({ id: 'outer-tamper', encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\ndata: [DONE]\n\n`,
      // Mismatched outer id on end
      `data: ${JSON.stringify({ id: 'c1', encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ id: 'wrong-end-id', encrypted_end: end1 })}\n\ndata: [DONE]\n\n`,
      // An event and a terminal frame cannot share one SSE record.
      `data: ${JSON.stringify({ encrypted_event: ev0, encrypted_end: end1 })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\ndata: [DONE]\n\n`,
      // Unknown outer key on SSE frame
      `data: ${JSON.stringify({ encrypted_event: ev0, untrusted_extra: 1 })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\ndata: [DONE]\n\n`,
      // Forged unauthenticated event: error bypass
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\nevent: error\ndata: {"error":{"message":"forged"}}\n\n`,
      // Unauthenticated plaintext data error
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: {"error":{"message":"forged"}}\n\n`,
      // Plaintext choices injected on SSE chunk
      `data: ${JSON.stringify({ encrypted_event: ev0, choices: [{ index: 0 }] })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\ndata: [DONE]\n\n`,
      // Wrong chunk_count in encrypted_end
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: encSse({ chunk_count: 99 }, E2EE_V4_FRAME_KIND_STREAM_END, 1, true) })}\n\ndata: [DONE]\n\n`,
      // Float token chunk_count: 1.0 in encrypted_end
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: encRawSse('{"chunk_count":1.0}', E2EE_V4_FRAME_KIND_STREAM_END, 1, true) })}\n\ndata: [DONE]\n\n`,
      // Incomplete abort error schema (missing code) must fail closed with VerificationError
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_abort: encSse({ chunk_count: 1, error: { message: 'boom', type: 'upstream_error' } }, E2EE_V4_FRAME_KIND_STREAM_ABORT, 1, true) })}\n\ndata: [DONE]\n\n`,
      // Extra unexpected key in encrypted_end
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: encSse({ chunk_count: 1, extra: true }, E2EE_V4_FRAME_KIND_STREAM_END, 1, true) })}\n\ndata: [DONE]\n\n`,
      // Trailing event after encrypted_end
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: end1 })}\n\ndata: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: [DONE]\n\n`,
      // Cross-replica response_salt splice mid-stream
      `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_end: encSse({ chunk_count: 1 }, E2EE_V4_FRAME_KIND_STREAM_END, 1, true, nacl.randomBytes(16)) })}\n\ndata: [DONE]\n\n`,
    ]) {
      const streamResp = await preparedSse.decryptResponse(
        new Response(badSse, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      );
      await expect(streamResp.text()).rejects.toMatchObject({
        failure: { code: 'e2ee.decryption_failed' },
      });
    }

    // Authenticated encrypted_abort raises ApiError with code api.stream_aborted
    const abort1 = encSse(
      {
        chunk_count: 1,
        error: {
          message: 'Upstream request failed',
          type: 'upstream_error',
          code: 502,
        },
      },
      E2EE_V4_FRAME_KIND_STREAM_ABORT,
      1,
      true,
    );
    const abortResp = await preparedSse.decryptResponse(
      new Response(
        `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_abort: abort1 })}\n\ndata: [DONE]\n\n`,
        { status: 200, headers: { 'content-type': 'text/event-stream' } },
      ),
    );
    await expect(abortResp.text()).rejects.toMatchObject({
      name: 'ApiError',
      failure: {
        code: 'api.stream_aborted',
        details: {
          providerErrorType: 'upstream_error',
          providerErrorCode: '502',
          providerMessage: 'Upstream request failed',
        },
      },
    });
    const abortErr = await preparedSse
      .decryptResponse(
        new Response(
          `data: ${JSON.stringify({ encrypted_event: ev0 })}\n\ndata: ${JSON.stringify({ encrypted_abort: abort1 })}\n\n`,
          { status: 200, headers: { 'content-type': 'text/event-stream' } },
        ),
      )
      .then((r) => r.text())
      .catch((e: unknown) => e);
    expect(abortErr).toBeInstanceOf(ApiError);

    // 3. Passthrough endpoint (/v1/embeddings)
    const embReq = new Request('https://example.test/v1/embeddings', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'embed-model', input: 'hello' }),
    });
    const preparedEmb = await prepareE2eeV4Request({
      request: embReq,
      modelKey,
    });
    const wireEmb = (await preparedEmb.request.json()) as Record<
      string,
      unknown
    >;
    expect(Object.keys(wireEmb).sort()).toEqual(['encrypted_request', 'model']);
    const embReplyPub = preparedEmb.request.headers.get('x-client-pub-key');
    const embReplyKey = {
      signingAlgo: suite.signing_algo,
      publicKey: embReplyPub ?? '',
    } as const;
    const decEmbReq = decryptE2eeBytesWithSharedSecret({
      ciphertext: wireEmb.encrypted_request as string,
      clientKeyPair: modelPair,
      field: 'encrypted_request',
      associatedData: buildE2eeV4RequestAad({
        replyKey: embReplyKey,
        endpointPath: '/v1/embeddings',
        outerModel: 'embed-model',
        outerStream: false,
      }),
    });
    const decodedEmbFrame = decodeE2eeV4RequestFrame(decEmbReq.plaintext);
    const innerEmbResp: SecureChatJsonObject = {
      object: 'list',
      model: 'embed-model',
      data: [{ index: 0, embedding: [0.1, 0.2] }],
      usage: { prompt_tokens: 1, total_tokens: 1 },
    };
    const embRespCt = encryptE2eeV4Blob({
      payload: innerEmbResp,
      replyKey: embReplyKey,
      requestSharedSecret: decEmbReq.sharedSecret,
      requestNonce: decodedEmbFrame.requestNonce,
      responseSalt: nacl.randomBytes(16),
      endpointPath: '/v1/embeddings',
      outerStream: false,
      frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
      chunkSeq: 0,
      isFinal: true,
    });
    const decEmbResp = await preparedEmb.decryptResponse(
      new Response(
        JSON.stringify({
          object: 'list',
          model: 'embed-model',
          usage: { prompt_tokens: 1, total_tokens: 1 },
          encrypted_response: embRespCt,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );
    expect(await decEmbResp.json()).toEqual(innerEmbResp);
  });

  it('preserves large integers (>2^53) losslessly across request, JSON response, and SSE frames', async () => {
    const modelKey = {
      signingAlgo: suite.signing_algo,
      publicKey: modelPair.publicKey,
    } as const;

    // 1. Request preservation (raw UTF-8 JSON bytes, including >53-bit seed).
    const rawImageReq =
      '{ "prompt" : "draw a cat", "model": "flux-model", "seed": 9007199254740993 }';
    const preparedImg = await prepareE2eeV4Request({
      request: new Request('https://example.test/v1/images/generations', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: rawImageReq,
      }),
      modelKey,
    });
    const wireImg = (await preparedImg.request.json()) as Record<
      string,
      unknown
    >;
    const imgReplyKey = {
      signingAlgo: suite.signing_algo,
      publicKey: preparedImg.request.headers.get('x-client-pub-key') ?? '',
    } as const;
    const decImgReq = decryptE2eeBytesWithSharedSecret({
      ciphertext: wireImg.encrypted_request as string,
      clientKeyPair: modelPair,
      field: 'encrypted_request',
      associatedData: buildE2eeV4RequestAad({
        replyKey: imgReplyKey,
        endpointPath: '/v1/images/generations',
        outerModel: 'flux-model',
        outerStream: false,
      }),
    });
    const decodedImgReqFrame = decodeE2eeV4RequestFrame(decImgReq.plaintext);
    expect(new TextDecoder().decode(decodedImgReqFrame.innerJsonBytes)).toBe(
      rawImageReq,
    );

    // 2. Non-streaming response preservation (calling text() must keep 9007199254740993).
    const rawImageResp =
      '{"id":"img-big-seed","created":1,"seed":9007199254740993,"data":[{"b64_json":"AA=="}]}';
    const encImgResp = encryptE2eeV4Blob({
      payload: {},
      rawPayloadBytes: new TextEncoder().encode(rawImageResp),
      replyKey: imgReplyKey,
      requestSharedSecret: decImgReq.sharedSecret,
      requestNonce: decodedImgReqFrame.requestNonce,
      responseSalt: nacl.randomBytes(16),
      endpointPath: '/v1/images/generations',
      outerStream: false,
      frameKind: E2EE_V4_FRAME_KIND_RESPONSE,
      chunkSeq: 0,
      isFinal: true,
    });
    const decImgResp = await preparedImg.decryptResponse(
      new Response(
        JSON.stringify({
          id: 'img-big-seed',
          encrypted_response: encImgResp,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );
    expect(await decImgResp.text()).toBe(rawImageResp);

    // 3. Streaming SSE preservation (compact >53-bit int AND multi-line JSON framing).
    const rawChatReq =
      '{"model":"test-model","stream":true,"seed":9007199254740993,"messages":[{"role":"user","content":"hi"}]}';
    const preparedSse = await prepareE2eeChatRequest({
      request: new Request('https://example.test/v1/chat/completions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: rawChatReq,
      }),
      modelKey,
      version: 4,
    });
    const wireSse = (await preparedSse.request.json()) as Record<
      string,
      unknown
    >;
    const sseReplyKey = {
      signingAlgo: suite.signing_algo,
      publicKey: preparedSse.request.headers.get('x-client-pub-key') ?? '',
    } as const;
    const decSseReq = decryptE2eeBytesWithSharedSecret({
      ciphertext: wireSse.encrypted_request as string,
      clientKeyPair: modelPair,
      field: 'encrypted_request',
      associatedData: buildE2eeV4RequestAad({
        replyKey: sseReplyKey,
        endpointPath: '/v1/chat/completions',
        outerModel: 'test-model',
        outerStream: true,
      }),
    });
    const decodedSseReqFrame = decodeE2eeV4RequestFrame(decSseReq.plaintext);
    expect(new TextDecoder().decode(decodedSseReqFrame.innerJsonBytes)).toBe(
      rawChatReq,
    );

    const sseSalt = nacl.randomBytes(16);
    const rawEv0 =
      '{"id":"chat-big","object":"chat.completion.chunk","seed":9007199254740993,"choices":[{"index":0,"delta":{"content":"a"}}]}';
    const rawEv1Multiline =
      '{\n  "id": "chat-big",\n  "seed": 9007199254740995,\n  "choices": [{"index": 0, "delta": {"content": "b"}}]\n}';
    const ev0Ct = encryptE2eeV4Blob({
      payload: {},
      rawPayloadBytes: new TextEncoder().encode(rawEv0),
      replyKey: sseReplyKey,
      requestSharedSecret: decSseReq.sharedSecret,
      requestNonce: decodedSseReqFrame.requestNonce,
      responseSalt: sseSalt,
      endpointPath: '/v1/chat/completions',
      outerStream: true,
      frameKind: E2EE_V4_FRAME_KIND_STREAM_EVENT,
      chunkSeq: 0,
      isFinal: false,
    });
    const ev1Ct = encryptE2eeV4Blob({
      payload: {},
      rawPayloadBytes: new TextEncoder().encode(rawEv1Multiline),
      replyKey: sseReplyKey,
      requestSharedSecret: decSseReq.sharedSecret,
      requestNonce: decodedSseReqFrame.requestNonce,
      responseSalt: sseSalt,
      endpointPath: '/v1/chat/completions',
      outerStream: true,
      frameKind: E2EE_V4_FRAME_KIND_STREAM_EVENT,
      chunkSeq: 1,
      isFinal: false,
    });
    const endCt = encryptE2eeV4Blob({
      payload: { chunk_count: 2 },
      replyKey: sseReplyKey,
      requestSharedSecret: decSseReq.sharedSecret,
      requestNonce: decodedSseReqFrame.requestNonce,
      responseSalt: sseSalt,
      endpointPath: '/v1/chat/completions',
      outerStream: true,
      frameKind: E2EE_V4_FRAME_KIND_STREAM_END,
      chunkSeq: 2,
      isFinal: true,
    });
    const sseWire =
      `data: ${JSON.stringify({ id: 'chat-big', encrypted_event: ev0Ct })}\n\n` +
      `data: ${JSON.stringify({ id: 'chat-big', encrypted_event: ev1Ct })}\n\n` +
      `data: ${JSON.stringify({ id: 'chat-big', encrypted_end: endCt })}\n\n` +
      'data: [DONE]\n\n';
    const decSseResp = await preparedSse.decryptResponse(
      new Response(sseWire, {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      }),
    );
    const outSse = await decSseResp.text();
    const records = outSse
      .split('\n\n')
      .filter((r) => r.length > 0)
      .map((r) =>
        r
          .split('\n')
          .map((line) => line.replace(/^data: /, ''))
          .join('\n'),
      );
    expect(records).toEqual([rawEv0, rawEv1Multiline, '[DONE]']);
  });
});
