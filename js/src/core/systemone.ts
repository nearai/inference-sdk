import { Buffer } from 'buffer';
import * as v from 'valibot';
import {
  ChatCompletionRequestSchema,
  hasSystemOneDecisionFields,
  SystemOneResponseSchema,
} from '../schemas';
import type { VerifiedCompletionResult } from '../types/inference-client';
import { ApiError } from '../utils/errors';
import { NO_ALIASING_HEADER } from './cloud-api';
import { removeE2eeHeaders } from './e2ee-request';
import type {
  InferenceSession,
  VerifyCapturedResponseParams,
} from './inference-client';

import { dispatch, type NativeAttempt, retryInference } from './retry';

type SendSystemOneParams = {
  readonly request: Request;
  readonly maxRetries: number;
  readonly attempt?: NativeAttempt;
  readonly encryptionEnabled: boolean;
  readonly validateDecision?: boolean;
  readonly headers: Headers;
  readonly getSession: (
    model: string,
  ) => Promise<InferenceSession<VerifiedCompletionResult>>;
};

export function parseSystemOneResponse<T>(
  bytes: Uint8Array,
  schema: v.GenericSchema<unknown, T>,
): T {
  try {
    return v.parse(
      schema,
      JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)),
    );
  } catch {
    throw invalidResponse('System One response');
  }
}

export async function captureSystemOne({
  request,
  maxRetries,
  attempt,
  encryptionEnabled,
  validateDecision,
  headers,
  getSession,
}: SendSystemOneParams): Promise<{
  response: Response;
  record: VerifyCapturedResponseParams<VerifiedCompletionResult>;
}> {
  if (encryptionEnabled)
    throw invalidInput('System One requires e2ee: false and ohttp: false');
  request.signal.throwIfAborted();
  const encoding = headers.get('content-encoding')?.trim().toLowerCase();
  const contentType = headers
    .get('content-type')
    ?.split(';')[0]
    .trim()
    .toLowerCase();
  if (
    (!validateDecision && encoding && encoding !== 'identity') ||
    (contentType !== 'application/json' &&
      contentType !== 'multipart/form-data')
  )
    throw invalidInput('an uncompressed System One request');
  const body = request.body?.pipeThrough(new TransformStream(), {
    signal: request.signal,
  });
  const source = new Response(body, { headers });
  let requestBody: Uint8Array<ArrayBuffer>;
  let parsed: unknown;
  if (contentType === 'multipart/form-data') {
    try {
      parsed = await inlineImageAssets(await source.formData());
    } catch {
      request.signal.throwIfAborted();
      throw invalidInput(
        'a TypeSafe System One request with PNG or JPEG images',
      );
    }
    requestBody = new TextEncoder().encode(JSON.stringify(parsed));
  } else {
    requestBody = new Uint8Array(await source.arrayBuffer());
    try {
      parsed = JSON.parse(
        new TextDecoder('utf-8', { fatal: true }).decode(requestBody),
      );
    } catch {
      throw invalidInput('a JSON System One request with a non-empty model');
    }
  }
  // Native calls generate uncompressed bodies. Keep the multipart boundary until parsing finishes.
  if (validateDecision || contentType === 'multipart/form-data')
    setJsonBodyHeaders(headers);
  const result = v.safeParse(ChatCompletionRequestSchema, parsed);
  if (!result.success)
    throw invalidInput('a JSON System One request with a non-empty model');
  if ('stream' in result.output)
    throw invalidInput('System One does not support streaming');
  let questions: Record<string, { type: string }> | undefined;
  if (validateDecision) {
    if (!hasSystemOneDecisionFields(result.output))
      throw invalidInput('a state and named questions with instructions');
    questions = result.output.questions;
  }
  removeE2eeHeaders(headers);
  for (const name of ['content-length', 'transfer-encoding', 'trailer'])
    headers.delete(name);
  headers.set(NO_ALIASING_HEADER, 'true');
  headers.set('accept', 'application/json');
  headers.set('accept-encoding', 'identity');
  const { response, session } = await retryInference(
    maxRetries,
    request.signal,
    async () => {
      const session = await getSession(result.output.model);
      request.signal.throwIfAborted();
      const httpRequest = new Request(request.url, {
        method: 'POST',
        headers,
        body: requestBody,
        signal: request.signal,
      });
      if (session.modelKey !== undefined)
        httpRequest.headers.set('x-model-pub-key', session.modelKey.publicKey);
      return {
        session,
        response: await dispatch(
          session.transport.fetch,
          httpRequest,
          'systemone',
          attempt,
        ),
      };
    },
  );
  if (!response.ok) {
    // Error bodies may contain private state; do not retain them.
    attempt?.observeResponse(response);
    await discardResponse(response);
    throw new ApiError({
      code: 'api.http_status',
      details: { resource: 'systemone', status: response.status },
      retryable: false,
    });
  }
  const decisionId = response.headers.get('x-generation-id');
  if (!decisionId) {
    await discardResponse(response);
    throw invalidResponse('System One X-Generation-Id');
  }
  let responseBody: Uint8Array<ArrayBuffer>;
  try {
    responseBody = new Uint8Array(await response.arrayBuffer());
  } catch (cause) {
    request.signal.throwIfAborted();
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource: 'systemone', reason: 'response_body' },
        retryable: false,
      },
      { cause },
    );
  }
  if (questions) {
    const { answers } = parseSystemOneResponse(
      responseBody,
      SystemOneResponseSchema,
    );
    for (const [name, question] of Object.entries(questions)) {
      if (!Object.hasOwn(answers, name) || answers[name].type !== question.type)
        throw invalidResponse('System One answers');
    }
  }
  // Fetch may retain compression headers after decoding the body.
  const responseHeaders = new Headers(response.headers);
  responseHeaders.delete('content-encoding');
  responseHeaders.delete('content-length');
  return {
    response: new Response(responseBody, {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders,
    }),
    record: {
      id: decisionId,
      requestBody,
      responseBody: Promise.resolve(responseBody),
      session,
    },
  };
}

async function inlineImageAssets(form: FormData) {
  const json = form.get('request');
  if (typeof json !== 'string') throw new TypeError('Missing request part');
  const request: { assets: Record<string, { part: string }> } =
    JSON.parse(json);
  const assets: Record<
    string,
    { type: 'image'; format: 'png' | 'jpeg'; data_base64: string }
  > = Object.create(null);
  for (const [name, { part }] of Object.entries(request.assets)) {
    const file = form.get(part);
    if (
      !file ||
      typeof file === 'string' ||
      (file.type !== 'image/png' && file.type !== 'image/jpeg')
    )
      throw new TypeError('Expected a PNG or JPEG image part');
    assets[name] = {
      type: 'image',
      format: file.type === 'image/png' ? 'png' : 'jpeg',
      data_base64: Buffer.from(await file.arrayBuffer()).toString('base64'),
    };
  }
  return { ...request, assets };
}

export function setJsonBodyHeaders(headers: Headers): void {
  for (const name of [
    'content-length',
    'content-encoding',
    'transfer-encoding',
    'trailer',
    'content-md5',
    'digest',
    'content-digest',
    'repr-digest',
  ])
    headers.delete(name);
  headers.set('content-type', 'application/json');
}

async function discardResponse(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Cleanup must not replace the classified HTTP/response error.
  }
}

export function invalidInput(expected: string): ApiError {
  return new ApiError({
    code: 'api.invalid_input',
    details: { field: 'systemone', reason: 'unsupported_value', expected },
  });
}

function invalidResponse(path: string): ApiError {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path,
      expected: 'a valid System One response and receipt ID',
      actual: 'missing or invalid',
    },
  });
}
