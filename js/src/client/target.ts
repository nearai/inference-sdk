import type { Session } from '../deployment/session';
import type { SelectTarget } from '../inference/execute';
import type {
  CapturedResponse,
  ReceiptBinding,
  SignerPolicy,
} from '../response/verify';
import { isVerificationError } from '../utils/errors';
import type { Deployments } from './deployments';

export type SaveReceipt = (record: CapturedResponse) => void;

export function bindReceipt(
  { signingAlgo, evidence, route }: Session,
  signerPolicy: SignerPolicy,
): ReceiptBinding {
  const useModel = signerPolicy !== 'gatewayOnly' && route !== undefined;
  return {
    signingAlgo,
    signerPolicy,
    gateway: evidence.gateway,
    reports: useModel ? evidence.models : [],
    selected: useModel ? route.selected : undefined,
  };
}

export function clientTarget(
  deployments: Deployments,
  save?: SaveReceipt,
): SelectTarget {
  return async (model, signal, plan) => {
    const session = await deployments.forRequest(
      model,
      signal,
      plan.pinModelKey,
    );
    const { route } = session;
    function onError(error: unknown): never {
      if (
        isVerificationError(error) &&
        error.failure.code === 'binding.spki_fingerprint_mismatch'
      )
        deployments.invalidate(model, session);
      throw error;
    }
    return {
      modelKey: route?.modelKey,
      retireKey: route?.ephemeral
        ? () => deployments.rejectKey(model, session)
        : undefined,
      record: save
        ? (exchange, policy) =>
            save({
              ...exchange,
              binding: bindReceipt(session, policy),
              fetchSignature: (query) =>
                session.fetchSignature(query).catch(onError),
            })
        : undefined,
      fetch: (input, init) => session.fetch(input, init).catch(onError),
    };
  };
}
