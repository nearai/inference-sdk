import * as v from 'valibot';
import { SystemOneResponseSchema } from '../schemas';
import type { VerifiedCompletionResult } from '../types/inference-client';
import type {
  SystemOneQuestions,
  SystemOneRequest,
  SystemOneRequestOptions,
  SystemOneResponse,
  SystemOneResult,
} from '../types/legacy-systemone';
import type {
  InferenceSession,
  VerifyCapturedResponseParams,
} from './inference-client';

import {
  captureSystemOne,
  invalidInput,
  invalidResponse,
  setJsonBodyHeaders,
} from './systemone';

type CreateSystemOneParams<
  Questions extends object & SystemOneQuestions<Questions>,
> = {
  readonly request: SystemOneRequest<Questions>;
  readonly options?: SystemOneRequestOptions;
  readonly baseUrl: string;
  readonly encryptionEnabled: boolean;
  readonly headers: Headers;
  readonly getSession: (
    model: string,
  ) => Promise<InferenceSession<VerifiedCompletionResult>>;
  readonly registerResponse: (
    params: VerifyCapturedResponseParams<VerifiedCompletionResult>,
  ) => void;
};

/** Send once and retain exact bytes for the client's ordinary verifyResponse API. */
export async function createSystemOne<
  Questions extends object & SystemOneQuestions<Questions>,
>({
  request,
  options,
  baseUrl,
  encryptionEnabled,
  headers,
  getSession,
  registerResponse,
}: CreateSystemOneParams<Questions>): Promise<SystemOneResult> {
  if (encryptionEnabled)
    throw invalidInput('System One requires e2ee: false and ohttp: false');
  if ('stream' in request)
    throw invalidInput('System One does not support streaming');
  options?.signal?.throwIfAborted();
  const body = JSON.stringify(request);
  setJsonBodyHeaders(headers);
  const httpRequest = new Request(new URL('systemone', baseUrl), {
    method: 'POST',
    headers,
    body,
    signal: options?.signal,
  });
  const captured = await captureSystemOne({
    request: httpRequest,
    encryptionEnabled,
    headers,
    getSession,
    registerResponse,
  });
  let data: SystemOneResponse;
  try {
    data = v.parse(
      SystemOneResponseSchema,
      JSON.parse(
        new TextDecoder('utf-8', { fatal: true }).decode(
          await captured.response.arrayBuffer(),
        ),
      ),
    );
  } catch {
    throw invalidResponse('System One response');
  }
  registerResponse(captured.record);
  return { data, decisionId: captured.record.id };
}
