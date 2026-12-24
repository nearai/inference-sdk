import type * as typesafe from '@typesafe-ai/sdk';

/** A TypeSafe request with the model used for deployment verification. */
export type SystemOneParams<
  Questions extends typesafe.Questions = typesafe.Questions,
> = typesafe.SystemOneRequest<Questions> & { model: string };
export type SystemOneDecision<
  Questions extends typesafe.Questions = typesafe.Questions,
> = typesafe.SystemOneResult<Questions> & { readonly decisionId: string };
