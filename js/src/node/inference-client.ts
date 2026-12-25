import { InferenceClientBase } from '../client/inference-client';
import type { InferenceConfigInput } from '../types/client';
import {
  createGatewayTransport,
  type GatewayVerificationOptions,
} from './deployment';
import { createPinnedTlsFetch } from './https';

export type InferenceClientOptions =
  InferenceConfigInput<GatewayVerificationOptions>;

/** Verified inference with Gateway TLS key pinning. */
export class InferenceClient extends InferenceClientBase {
  constructor(options: InferenceClientOptions = {}) {
    super(
      options,
      createGatewayTransport(options.gatewayVerification, (fingerprint) =>
        this.createPinnedTlsFetch(fingerprint),
      ),
    );
  }

  protected createPinnedTlsFetch(
    spkiFingerprint: string,
  ): typeof globalThis.fetch {
    return createPinnedTlsFetch(spkiFingerprint);
  }
}
