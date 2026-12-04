import type {
  Questions,
  SystemOneRequest as OfficialRequest,
  SystemOneResult,
} from '@typesafe-ai/sdk';

/** A TypeSafe request with the model used for deployment verification. */
export type SystemOneRequest<Q extends Questions = Questions> =
  OfficialRequest<Q> & { model: string };
export type SystemOneDecision<Q extends Questions = Questions> =
  SystemOneResult<Q> & { readonly decisionId: string };
