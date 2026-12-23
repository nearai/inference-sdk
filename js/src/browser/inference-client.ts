import { InferenceClientBase } from '../inference-client';
import type { InferenceConfigInput } from '../types/inference-client';
import {
  createGatewayTransport,
  type GatewayVerificationOptions,
} from './gateway';

export type InferenceClientOptions =
  InferenceConfigInput<GatewayVerificationOptions>;

/** Verified inference using standard Fetch. */
export class InferenceClient extends InferenceClientBase {
  constructor(options: InferenceClientOptions = {}) {
    super(options, createGatewayTransport(options.gatewayVerification));
  }
}
