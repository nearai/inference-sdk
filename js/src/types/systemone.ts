import type * as typesafe from '@typesafe-ai/sdk';

export type SystemOneQuestion = typesafe.Question;
export type SystemOneBoxCoordinates = typesafe.BoxCoordinates;
export type ResultFor<Q extends SystemOneQuestion> = typesafe.ResultFor<Q>;
export type SystemOneAnswer = ResultFor<SystemOneQuestion>;
export type SystemOneResponse<
  Q extends typesafe.Questions = typesafe.Questions,
> = typesafe.SystemOneResult<Q>;

/** A TypeSafe request with the model used for deployment verification. */
export type SystemOneParams<Q extends typesafe.Questions = typesafe.Questions> =
  typesafe.SystemOneRequest<Q> & { model: string };
export type SystemOneDecision<
  Q extends typesafe.Questions = typesafe.Questions,
> = SystemOneResponse<Q> & { readonly decisionId: string };

export type SystemOneRequestOptions = Omit<typesafe.RequestOptions, 'retry'> & {
  readonly retry?: Partial<Pick<typesafe.RetryPolicy, 'maxRetries'>>;
};
