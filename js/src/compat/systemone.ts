import type * as v from 'valibot';
import { mergeCloudApiRequestHeaders } from '../cloud-api/connection';
import type { Deployments } from '../client/deployments';
import { clientTarget } from '../client/target';
import { sendInference } from '../inference/execute';
import type { InferenceConfig } from '../inference/options';
import type { CapturedResponse } from '../response/verify';
import type { Receipts } from '../client/receipts';
import {
  systemOneResponseSchema,
  TokenCountSchema,
} from '../schemas/systemone';
import { setJsonBodyHeaders } from '../transport/headers';
import { retryCount } from '../transport/retry';
import { invalidInput, parseSystemOneResponse } from '../inference/systemone';

const LegacySystemOneResponseSchema =
  /* @__PURE__ */ systemOneResponseSchema(TokenCountSchema);

export async function sendLegacySystemOne<
  Questions extends object & LegacySystemOneQuestions<Questions>,
>(
  config: InferenceConfig,
  deployments: Deployments,
  receipts: Receipts,
  request: SystemOneRequest<Questions>,
  options?: SystemOneRequestOptions,
): Promise<SystemOneResult> {
  const saveReceipt = receipts.recorder();
  const maxRetries = retryCount(options?.maxRetries ?? config.cloud.maxRetries);
  if ('stream' in request)
    throw invalidInput('System One does not support streaming');
  options?.signal?.throwIfAborted();
  const headers = mergeCloudApiRequestHeaders({
    configuration: config.cloud.request,
    requestHeaders: options?.headers,
  });
  setJsonBodyHeaders(headers);
  const body = JSON.stringify(request);
  const httpRequest = new Request(new URL('systemone', config.cloud.baseUrl), {
    method: 'POST',
    body,
    signal: options?.signal,
  });
  // Validate the legacy result before publishing its receipt to the client.
  let captured!: CapturedResponse;
  await sendInference(config, httpRequest, {
    source: 'fetch',
    maxRetries,
    headers,
    select: clientTarget(deployments, (record) => {
      captured = record;
    }),
  });
  const data = parseSystemOneResponse(
    await captured.responseBody,
    LegacySystemOneResponseSchema,
  );
  saveReceipt(captured);
  return { data, decisionId: captured.id };
}

/**
 * Text or structured JSON passed through to the decision model.
 * @deprecated Use the state type from SystemOneParams.
 */
export type SystemOneContent = string | object;

/**
 * JSON image data referenced by its key in the request's assets map.
 * @deprecated Use the System One decision API and TypeSafe question and image types.
 */
export type SystemOneImageAsset = {
  readonly type?: 'image';
  readonly format: 'png' | 'jpg' | 'jpeg';
  readonly data_base64: string;
};

/** @deprecated Use typesafe.Question. */
export type SystemOneQuestion<
  Choices extends Readonly<
    Record<keyof Choices, SystemOneContent | null>
  > = Readonly<Record<string, SystemOneContent | null>>,
> =
  | {
      readonly type: 'noul';
      readonly instructions: SystemOneContent;
      readonly criteria?: {
        readonly true?: SystemOneContent;
        readonly false?: SystemOneContent;
      };
    }
  | {
      readonly type: 'choice';
      readonly instructions: SystemOneContent;
      readonly criteria: Choices;
    }
  | {
      readonly type: 'score';
      readonly instructions: SystemOneContent;
      readonly criteria: readonly SystemOneContent[];
    }
  | {
      readonly type: 'box';
      readonly instructions: SystemOneContent;
      readonly criteria?: never;
    };

// Distribute over question unions so explicitly annotated generic questions
// retain the known keys of each choice variant.
type CheckedSystemOneQuestion<Question> = Question extends {
  readonly criteria: infer Choices extends object;
}
  ? SystemOneQuestion<Readonly<Record<keyof Choices, SystemOneContent | null>>>
  : SystemOneQuestion;

/**
 * Validate the named questions without requiring a string index signature.
 * @deprecated Use the System One decision API and TypeSafe question and image types.
 */
type LegacySystemOneQuestions<Questions> = {
  readonly [Name in keyof Questions as Name]: CheckedSystemOneQuestion<
    Questions[Name]
  >;
};

/** @deprecated Use SystemOneParams with client.systemOne(). */
export type SystemOneRequest<
  Questions extends object & LegacySystemOneQuestions<Questions> = Readonly<
    Record<string, SystemOneQuestion>
  >,
> = {
  readonly model: string;
  readonly state: SystemOneContent;
  readonly questions: Questions;
  readonly assets?: Readonly<Record<string, SystemOneImageAsset>>;
};

/** @deprecated Use typesafe.SystemOneResult. */
export type SystemOneResponse = v.InferOutput<
  typeof LegacySystemOneResponseSchema
>;
/** @deprecated Use typesafe.ResultFor. */
export type SystemOneAnswer = SystemOneResponse['answers'][string];
/** @deprecated Use typesafe.BoxCoordinates. */
export type SystemOneBoxCoordinates = Extract<
  SystemOneAnswer,
  { type: 'box' }
>['box'];

/** @deprecated Use TypeSafeRequestOptions. */
export type SystemOneRequestOptions = {
  readonly maxRetries?: number;
  readonly headers?: HeadersInit;
  readonly signal?: AbortSignal;
};

/**
 * Unverified output; pass decisionId to client.verifyResponse() to verify it.
 * @deprecated Use the System One decision API and TypeSafe question and image types.
 */
export type SystemOneResult = {
  readonly data: SystemOneResponse;
  /** Generation ID from X-Generation-Id, used to retrieve and verify the signature. */
  readonly decisionId: string;
};

/** @deprecated Use client.systemOne() instead. */
export type InferenceSystemOne = {
  /** @deprecated Use `client.systemOne()` instead. */
  readonly create: <
    const Questions extends object & LegacySystemOneQuestions<Questions>,
  >(
    request: SystemOneRequest<Questions>,
    options?: SystemOneRequestOptions,
  ) => Promise<SystemOneResult>;
};
