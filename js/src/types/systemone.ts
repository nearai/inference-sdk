import type * as typeSafeSdk from '@typesafe-ai/sdk';

export type SystemOneQuestion = typeSafeSdk.Question;
export type SystemOneBoxCoordinates = typeSafeSdk.BoxCoordinates;
export type ResultFor<Q extends SystemOneQuestion> = typeSafeSdk.ResultFor<Q>;
export type SystemOneAnswer = ResultFor<SystemOneQuestion>;
export type SystemOneResponse<Q extends typeSafeSdk.Questions> =
  typeSafeSdk.SystemOneResult<Q>;

/** A TypeSafe request with the model used for deployment verification. */
export type SystemOneRequest<
  Q extends typeSafeSdk.Questions = typeSafeSdk.Questions,
> = typeSafeSdk.SystemOneRequest<Q> & { model: string };
export type SystemOneDecision<
  Q extends typeSafeSdk.Questions = typeSafeSdk.Questions,
> = SystemOneResponse<Q> & { readonly decisionId: string };

export type SystemOneRequestOptions = Omit<typeSafeSdk.RequestOptions, 'retry'>;
