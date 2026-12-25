import { InferenceClientBase } from '../client/inference-client';
import type { InferenceConfigInput } from '../types/client';
import {
  createGatewayTransport,
  type GatewayVerificationOptions,
} from './deployment';

export type InferenceClientOptions =
  InferenceConfigInput<GatewayVerificationOptions>;

/** Verified inference using standard Fetch. */
export class InferenceClient extends InferenceClientBase {
  constructor(options: InferenceClientOptions = {}) {
    super(options, createGatewayTransport(options.gatewayVerification));
  }
}
