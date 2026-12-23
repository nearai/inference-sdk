import type * as typesafe from '@typesafe-ai/sdk';

/** A TypeSafe request with the model used for deployment verification. */
export type SystemOneParams<Q extends typesafe.Questions = typesafe.Questions> =
  typesafe.SystemOneRequest<Q> & { model: string };
export type SystemOneDecision<
  Q extends typesafe.Questions = typesafe.Questions,
> = typesafe.SystemOneResult<Q> & { readonly decisionId: string };
