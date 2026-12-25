import type {
  DeploymentPolicy,
  DeploymentSettings,
  GatewaySettings,
} from './deployment';
import type { E2eeOptions } from './inference';

export type InferenceConfigInput<Gateway = GatewaySettings> =
  DeploymentSettings<Gateway> &
    E2eeOptions & {
      /** @deprecated Use modelVerification.policy.deployment with the same callback. */
      readonly deploymentPolicy?: DeploymentPolicy;
      /**
       * How long to reuse a successfully verified Gateway/model session for the
       * same model across verifyDeployment() and inference requests.
       * Defaults to 60 minutes. Set `0` to verify every request.
       */
      readonly attestationCacheTimeToLiveMs?: number;
      /** Retain response verification records for this long after the body finishes. Defaults to 60 minutes. */
      readonly responseCacheTimeToLiveMs?: number;
    };
