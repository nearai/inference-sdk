import type * as v from 'valibot';
import type { SystemOneResponseSchema } from '../schemas';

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

/** @deprecated Use SystemOneQuestion from the SDK entry point. */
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
export type SystemOneQuestions<Questions> = {
  readonly [Name in keyof Questions as Name]: CheckedSystemOneQuestion<
    Questions[Name]
  >;
};

/** @deprecated Use SystemOneParams with client.systemOne(). */
export type SystemOneRequest<
  Questions extends object & SystemOneQuestions<Questions> = Readonly<
    Record<string, SystemOneQuestion>
  >,
> = {
  readonly model: string;
  readonly state: SystemOneContent;
  readonly questions: Questions;
  readonly assets?: Readonly<Record<string, SystemOneImageAsset>>;
};

/** @deprecated Use SystemOneResponse from the SDK entry point. */
export type SystemOneResponse = v.InferOutput<typeof SystemOneResponseSchema>;
/** @deprecated Use SystemOneAnswer from the SDK entry point. */
export type SystemOneAnswer = SystemOneResponse['answers'][string];
/** @deprecated Use SystemOneBoxCoordinates from the SDK entry point. */
export type SystemOneBoxCoordinates = Extract<
  SystemOneAnswer,
  { type: 'box' }
>['box'];

/** @deprecated Use SystemOneRequestOptions from the SDK entry point. */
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
    const Questions extends object & SystemOneQuestions<Questions>,
  >(
    request: SystemOneRequest<Questions>,
    options?: SystemOneRequestOptions,
  ) => Promise<SystemOneResult>;
};
