import { decodeInferenceRequest } from '../boundaries/inference';
import { NO_ALIASING_HEADER } from '../cloud-api/connection';
import type { ModelKey } from '../encryption/model-key';
import { prepareDecodedRequest } from '../encryption/request';
import { captureCompletion } from '../response/capture';
import { removeE2eeHeaders } from '../transport/headers';
import { isPqAlgorithm } from '../utils/algorithms';
import { invalidInput, VerificationError } from '../utils/errors';
import { receiveJson } from './json';
import type { Operation, RequestContext } from './protocol';
import { parseSystemOne } from './systemone';

function preparePlaintext(
  { request, headers, config, plan }: RequestContext,
  requestBody: Uint8Array<ArrayBuffer>,
  modelKey?: ModelKey,
) {
  const wire = new Headers(headers);
  removeE2eeHeaders(wire);
  wire.set(NO_ALIASING_HEADER, 'true');
  if (plan.response.kind === 'messages') {
    // Discard the Anthropic client's placeholder key.
    const key = config.cloud.request.defaultHeaders.get('x-api-key');
    if (key === null) wire.delete('x-api-key');
    else wire.set('x-api-key', key);
    if (!wire.has('anthropic-version'))
      wire.set('anthropic-version', '2023-06-01');
  }
  if (isPqAlgorithm(config.signingAlgo))
    wire.set('x-signing-algo', config.signingAlgo);
  if (modelKey) wire.set('x-model-pub-key', modelKey.publicKey);
  return {
    request: new Request(request, { headers: wire, body: requestBody }),
    requestBody,
  };
}

export async function parseRequest(
  context: RequestContext,
): Promise<Operation> {
  const { request, headers, plan, source } = context;
  const { response, encryption } = plan;
  if (response.kind === 'systemone') return parseSystemOne(context);

  const decoded = await decodeInferenceRequest(request);
  const { body } = decoded;
  const encryptedPq = encryption && isPqAlgorithm(context.config.signingAlgo);
  if (
    response.kind === 'json' &&
    (encryptedPq ? body.stream !== undefined : body.stream === true)
  )
    throw invalidInput({
      field: 'stream',
      reason: 'unsupported_value',
      expected: 'a non-streaming JSON request',
    });
  // Raw HTTP accepts either presentation. Encrypted v4 checks its own framing.
  const expectedStream =
    source === 'provider' && encryption?.version !== 4
      ? body.stream === true
      : undefined;
  return {
    model: body.model,
    resource: 'completion',
    prepare(modelKey) {
      if (!encryption)
        return preparePlaintext(context, decoded.wireBytes, modelKey);
      if (!modelKey)
        throw new VerificationError({
          code: 'policy.model_attestation_required',
        });
      return prepareDecodedRequest(
        {
          request,
          headers,
          modelKey,
          version: encryption.version,
          keyMode: encryption.keyMode,
        },
        decoded,
        encryption.path,
      );
    },
    receive(reply) {
      if (response.kind === 'json')
        return receiveJson(response, reply, context.config);
      return captureCompletion(response.kind, reply, expectedStream);
    },
  };
}
