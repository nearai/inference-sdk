// Gateway and model receipts expose the verified ID.
import type {
  VerifiedGatewayCompletionResult,
  VerifiedModelCompletionResult,
  VerifiedModelAttestation,
} from '../src';

declare const gateway: VerifiedGatewayCompletionResult;
declare const model: VerifiedModelCompletionResult;

const ids: string[] = [gateway.id, model.id];
void ids;

const modelReports: readonly VerifiedModelAttestation[] = model.attestations;
void modelReports;
