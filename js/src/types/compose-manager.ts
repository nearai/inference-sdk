import type * as v from 'valibot';
import type {
  ComposeManagerActionFieldsSchema,
  ComposeManagerActionValueSchema,
} from '../schemas/attestation';
import type { AttestationEventLog } from './attestation-common';
import type { RuntimeMeasurements, TcbStatus } from './verification';

/** Signed action fields retain their wire names for canonical JSON hashing. */
export type ComposeManagerAction = v.InferOutput<
  typeof ComposeManagerActionFieldsSchema
> &
  Record<string, v.InferOutput<typeof ComposeManagerActionValueSchema>>;

/** Deployment-control evidence, separate from the model signer's quote. */
export type ComposeManagerAttestation = {
  readonly actions: readonly ComposeManagerAction[];
  readonly actionsHash: string;
  readonly nonce: string;
  readonly intelQuote: string;
  readonly eventLog: AttestationEventLog;
  readonly reportedQuoteData?: string;
};

/** Quote-authenticated actions under the model's measured appCompose configuration. */
export type VerifiedComposeManagerAttestation = {
  readonly actions: readonly ComposeManagerAction[];
  readonly tcbStatus: TcbStatus;
  readonly advisoryIds: readonly string[];
  readonly runtimeMeasurements: RuntimeMeasurements;
};
