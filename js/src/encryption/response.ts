import { limitResponseBody } from '../transport/body';
import {
  isJsonContentType,
  isServerSentEventResponse,
  removeTransformedBodyHeaders,
} from '../transport/headers';
import { parseJsonBytes } from '../utils/common';
import {
  ApiError,
  isApiError,
  isVerificationError,
  VerificationError,
} from '../utils/errors';
import type { E2eeClientKeyPair } from './classical';
import {
  createE2eeChatSseTransform,
  decryptE2eeChatResponse,
  parseE2eeChatResponse,
} from './v3/chat';
import { asJsonObject, type OpenV4Frame, openV4Response } from './v4/protocol';
import { createE2eeV4SseTransform } from './v4/stream';

export async function decryptV4Response(
  response: Response,
  open: OpenV4Frame,
  outerStream: boolean,
  limit?: number,
): Promise<Response> {
  if (!response.ok) return response;
  response = limitResponseBody(response, limit);
  const headers = new Headers(response.headers);
  removeTransformedBodyHeaders(headers);
  const init = {
    status: response.status,
    statusText: response.statusText,
    headers,
  };
  if (outerStream) {
    if (!isServerSentEventResponse(response) || response.body === null) {
      throw unexpectedContentType(response);
    }
    return new Response(
      response.body.pipeThrough(createE2eeV4SseTransform(open)),
      init,
    );
  }
  if (!isJsonContentType(response.headers.get('content-type'))) {
    throw unexpectedContentType(response);
  }
  const body = asJsonObject(await readResponseJson(response));
  if (!body) throw invalidResponse();
  const { rawText } = await openV4Response(open, body);
  headers.set('content-type', 'application/json');
  return new Response(rawText, init);
}

function unexpectedContentType(response: Response): VerificationError {
  void response.body?.cancel().catch(() => undefined);
  return new VerificationError({
    code: 'e2ee.decryption_failed',
    details: { field: 'content_type' },
  });
}

export async function decryptV3Response(
  response: Response,
  clientKeyPair: E2eeClientKeyPair,
): Promise<Response> {
  if (!response.ok) return response;
  const headers = new Headers(response.headers);
  removeTransformedBodyHeaders(headers);
  if (isServerSentEventResponse(response)) {
    if (response.body === null) throw invalidResponse();
    return new Response(
      response.body.pipeThrough(createE2eeChatSseTransform({ clientKeyPair })),
      { status: response.status, statusText: response.statusText, headers },
    );
  }
  const body = parseE2eeChatResponse({
    body: await readResponseJson(response),
  });
  const decrypted = decryptE2eeChatResponse({ body, clientKeyPair });
  headers.set('content-type', 'application/json');
  return new Response(JSON.stringify(decrypted), {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function readResponseJson(response: Response): Promise<unknown> {
  let bytes: ArrayBuffer;
  try {
    bytes = await response.arrayBuffer();
  } catch (cause) {
    if (isApiError(cause) || isVerificationError(cause)) throw cause;
    throw new ApiError(
      {
        code: 'api.transport_failed',
        details: { resource: 'completion', reason: 'response_body' },
        retryable: true,
      },
      { cause },
    );
  }
  try {
    return parseJsonBytes(bytes);
  } catch {
    throw invalidResponse();
  }
}

function invalidResponse(): ApiError {
  return new ApiError({
    code: 'api.invalid_response',
    details: {
      path: 'Chat Completions response',
      expected: 'an encrypted Chat Completions response',
      actual: 'invalid',
    },
  });
}
