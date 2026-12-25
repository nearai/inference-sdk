import { resolveCloudApiOptions } from '../cloud-api/connection';
import {
  isPqModelKey,
  type ModelKey,
  modelKeyPin,
  resolveKeyMode,
} from '../encryption/model-key';
import type { ProviderOptions } from '../providers/provider';
import { claimReceipt } from '../response/receipt';
import type { StandaloneOptions } from '../types/inference';
import { invalidInput, VerificationError } from '../utils/errors';
import { providerRequest, type Target } from './execute';
import { resolveEncryption } from './options';

function resolveModelKey(key: ModelKey): ModelKey {
  if (isPqModelKey(key)) return { ...key };
  try {
    return { ...key, publicKey: modelKeyPin(key) };
  } catch (cause) {
    throw new VerificationError(
      { code: 'e2ee.model_public_key_invalid' },
      { cause },
    );
  }
}

export function standalone(options: StandaloneOptions): ProviderOptions {
  const { modelKey, receipt } = options;
  const signingAlgo = modelKey?.signingAlgo ?? options.signingAlgo;
  if (options.signingAlgo && options.signingAlgo !== signingAlgo)
    throw invalidInput({
      field: 'signingAlgo',
      reason: 'unsupported_value',
      expected: 'the algorithm of the model key',
    });
  const cloud = resolveCloudApiOptions(options);
  const modelKeyMode = resolveKeyMode(modelKey, options.modelKeyMode);
  const encryption = resolveEncryption(
    { ...options, modelKeyMode },
    signingAlgo,
  );
  if (encryption && !modelKey)
    throw invalidInput({
      field: 'modelKey',
      reason: 'unsupported_value',
      expected: 'a model key for E2EE',
    });
  const config = { cloud, signingAlgo, encryption, ohttp: false };
  const key = modelKey && resolveModelKey(modelKey);
  const target: Target = {
    fetch: options.fetch ?? globalThis.fetch,
    modelKey: key,
    record: receipt && claimReceipt(receipt, { modelKey: key, signingAlgo }),
  };
  return {
    cloud,
    startRequest: () => providerRequest(config, () => target),
  };
}
