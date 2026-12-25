import { Buffer } from 'buffer';
import * as v from 'valibot';
import { NO_ALIASING_HEADER } from '../cloud-api/connection';
import { fillReceipt } from '../response/capture';
import { InferenceRequestSchema } from '../schemas/inference';
import {
  hasSystemOneDecisionFields,
  SystemOneResponseSchema,
} from '../schemas/systemone';
import {
  mediaTypeEssence,
  removeE2eeHeaders,
  setJsonBodyHeaders,
} from '../transport/headers';
import { responseDelay, SendError } from '../transport/retry';
import { parseJsonBytes } from '../utils/common';
import { ApiError, invalidInput as invalidRequest } from '../utils/errors';
import type { Operation, RequestContext } from './protocol';

export function parseSystemOneResponse<T>(
  bytes: Uint8Array,
  schema: v.GenericSchema<unknown, T>,
): T {
  try {
    return v.parse(schema, parseJsonBytes(bytes));
  } catch {
    throw invalidResponse('System One response');
  }
}

export async function parseSystemOne({
  request,
  headers,
  config,
  source,
}: RequestContext): Promise<Operation> {
  request.signal.throwIfAborted();
  const apiKey = config.cloud.request.defaultHeaders.get('api-key');
  if (apiKey === null) headers.delete('api-key');
  else headers.set('api-key', apiKey);
  const { model, requestBody, questions } = await prepareDecision(
    request,
    headers,
    source,
  );
  return {
    model,
    resource: 'systemone',
    prepare(modelKey) {
      const wire = new Request(request.url, {
        method: 'POST',
        headers,
        body: requestBody,
        signal: request.signal,
      });
      if (modelKey) wire.headers.set('x-model-pub-key', modelKey.publicKey);
      return { request: wire, requestBody };
    },
    async receive({ response, signal, receipt }) {
      if (source === 'provider' && !response.ok) return response;
      const { decisionId, responseBody } = await readDecision(response, signal);
      if (questions) verifyAnswers(responseBody, questions);
      if (receipt)
        fillReceipt(receipt, decisionId, Promise.resolve(responseBody));
      // Fetch may retain compression headers after decoding the body.
      const responseHeaders = new Headers(response.headers);
      responseHeaders.delete('content-encoding');
      responseHeaders.delete('content-length');
      return new Response(responseBody.length ? responseBody : null, {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders,
      });
    },
  };
}

type Questions = Record<string, { type: string }>;

async function prepareDecision(
  request: Request,
  headers: Headers,
  source: RequestContext['source'],
) {
  const contentType = mediaTypeEssence(headers.get('content-type'));
  const encoding = headers.get('content-encoding')?.trim().toLowerCase();
  if (source === 'fetch' && encoding && encoding !== 'identity')
    throw invalidInput('an uncompressed System One request');
  if (
    contentType !== 'application/json' &&
    contentType !== 'multipart/form-data'
  )
    throw invalidInput('an uncompressed System One request');

  const body = request.body?.pipeThrough(new TransformStream(), {
    signal: request.signal,
  });
  const input = new Response(body, { headers });
  const multipart = contentType === 'multipart/form-data';
  const { parsed, requestBody } = multipart
    ? await readMultipartDecision(input, request.signal)
    : await readJsonDecision(input);
  const { model, questions } = validateDecision(parsed, source);

  // Keep the multipart boundary until the body has been converted to JSON.
  if (source === 'provider' || multipart) setJsonBodyHeaders(headers);
  else {
    headers.delete('content-length');
    headers.delete('transfer-encoding');
    headers.delete('trailer');
  }
  removeE2eeHeaders(headers);
  headers.set(NO_ALIASING_HEADER, 'true');
  headers.set('accept', 'application/json');
  headers.set('accept-encoding', 'identity');
  return { model, requestBody, questions };
}

async function readMultipartDecision(input: Response, signal: AbortSignal) {
  let parsed: unknown;
  try {
    parsed = await inlineImageAssets(await input.formData());
  } catch {
    signal.throwIfAborted();
    throw invalidInput('a TypeSafe System One request with PNG or JPEG images');
  }
  return {
    parsed,
    requestBody: new TextEncoder().encode(JSON.stringify(parsed)),
  };
}

async function readJsonDecision(input: Response) {
  // Preserve the exact JSON bytes for request signing.
  const requestBody = new Uint8Array(await input.arrayBuffer());
  try {
    const parsed: unknown = parseJsonBytes(requestBody);
    return { parsed, requestBody };
  } catch {
    throw invalidInput('a JSON System One request with a non-empty model');
  }
}

function validateDecision(value: unknown, source: RequestContext['source']) {
  const result = v.safeParse(InferenceRequestSchema, value);
  if (!result.success)
    throw invalidRequest({
      field: 'model',
      reason: 'missing_model',
      expected: 'a non-empty model ID',
    });
  const { output } = result;
  if ('stream' in output)
    throw invalidInput('System One does not support streaming');
  if (source === 'fetch') return { model: output.model };
  if (!hasSystemOneDecisionFields(output))
    throw invalidInput('a state and named questions with instructions');
  return { model: output.model, questions: output.questions };
}

export function readDecisionId(response: Response): string {
  const decisionId = response.headers.get('x-generation-id');
  if (!decisionId) {
    void response.body?.cancel().catch(() => undefined);
    throw invalidResponse('System One X-Generation-Id');
  }
  return decisionId;
}

async function readDecision(response: Response, signal: AbortSignal) {
  if (!response.ok) {
    // Error bodies may contain private state; do not retain them.
    void response.body?.cancel().catch(() => undefined);
    throw new SendError(
      {
        code: 'api.http_status',
        details: { resource: 'systemone', status: response.status },
        retryable: false,
      },
      responseDelay(response),
    );
  }
  const decisionId = readDecisionId(response);
  let responseBody: Uint8Array<ArrayBuffer>;
  try {
    responseBody = new Uint8Array(await response.arrayBuffer());
  } catch (cause) {
    signal.throwIfAborted();
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource: 'systemone', reason: 'response_body' },
        retryable: false,
      },
      { cause },
    );
  }
  return { decisionId, responseBody };
}

function verifyAnswers(responseBody: Uint8Array, questions: Questions) {
  const { answers } = parseSystemOneResponse(
    responseBody,
    SystemOneResponseSchema,
  );
  for (const [name, question] of Object.entries(questions)) {
    if (!Object.hasOwn(answers, name) || answers[name].type !== question.type)
      throw invalidResponse('System One answers');
  }
}

async function inlineImageAssets(form: FormData) {
  const requests = form.getAll('request');
  if (requests.length !== 1 || typeof requests[0] !== 'string')
    throw new TypeError('Expected one request part');
  const request: { assets: Record<string, { part: string }> } = JSON.parse(
    requests[0],
  );
  if (typeof request.assets !== 'object' || Array.isArray(request.assets))
    throw new TypeError('Expected named image assets');
  const assets = [];
  for (const [name, { part }] of Object.entries(request.assets)) {
    if (typeof part !== 'string' || !part)
      throw new TypeError('Expected an image part name');
    const files = form.getAll(part);
    const file = files[0];
    if (files.length !== 1 || typeof file === 'string')
      throw new TypeError('Expected one image file');
    const media = mediaTypeEssence(file.type);
    if (media !== 'image/png' && media !== 'image/jpeg')
      throw new TypeError('Expected a PNG or JPEG image part');
    const image = {
      type: 'image',
      format: media === 'image/png' ? 'png' : 'jpeg',
      data_base64: Buffer.from(await file.arrayBuffer()).toString('base64'),
    } as const;
    assets.push([name, image] as const);
  }
  return { ...request, assets: Object.fromEntries(assets) };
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
