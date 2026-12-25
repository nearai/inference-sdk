import type {
  GatewayAttestationVerifiers,
  GatewayVerificationPolicy,
  InferenceClientOptions,
  MeasuredDeployment,
  ModelAttestationVerifiers,
  ModelVerificationPolicy,
  VerifyDeploymentOptions,
  VerifyGatewayAttestationParams,
  VerifyModelAttestationParams,
} from '../src/browser';

declare const gatewayVerifiers: GatewayAttestationVerifiers;
declare const modelVerifiers: ModelAttestationVerifiers;
const gatewayPolicy: GatewayVerificationPolicy = {
  deployment(value) {
    value satisfies MeasuredDeployment;
  },
};
const modelPolicy: ModelVerificationPolicy = {
  deployment({ model, deployment }) {
    model satisfies string;
    deployment satisfies MeasuredDeployment;
  },
};
const options = {
  gatewayVerification: { policy: gatewayPolicy, verifiers: gatewayVerifiers },
  modelVerification: { policy: modelPolicy, verifiers: modelVerifiers },
};
options satisfies InferenceClientOptions;
options satisfies VerifyDeploymentOptions;

declare const gatewayParams: VerifyGatewayAttestationParams;
declare const modelParams: VerifyModelAttestationParams;
// @ts-expect-error Bare Gateway verification returns the deployment for inspection.
gatewayParams.policy?.deployment;
// @ts-expect-error Bare model verification has no requested model ID.
modelParams.policy?.deployment;
