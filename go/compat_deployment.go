package nearai

import "context"

// Deprecated: Use VerifyDeployment.
func (c *InferenceClient) Verify(ctx context.Context, model string) (AttestationVerificationResult, error) {
	return c.VerifyDeployment(ctx, model)
}

// Deprecated: Use VerifyDeployment with VerifyOptions.
func (c *InferenceClient) VerifyWithOptions(ctx context.Context, model string, o VerifyOptions) (AttestationVerificationResult, error) {
	return c.VerifyDeployment(ctx, model, o)
}

// Deprecated: Use Policy.Deployment for inference or VerifyDeployment.
// For individual attestations, inspect the returned Deployment.
type DeploymentVerifier func(context.Context, MeasuredDeployment) error

func (o InferenceOptions) hasLegacyModelPolicy() bool {
	return o.DeploymentPolicy != nil || o.ModelVerification.DeploymentVerifier != nil
}

// The original Go callbacks ran in sequence before GPU verification.
func (o InferenceOptions) applyLegacyModelPolicy(model string, checks *ModelVerificationOptions) {
	policy := o.DeploymentPolicy
	if policy == nil {
		return
	}
	verifier := checks.DeploymentVerifier
	checks.DeploymentVerifier = func(ctx context.Context, d MeasuredDeployment) error {
		if verifier != nil {
			if err := verifier(ctx, d); err != nil {
				return err
			}
		}
		return policy(ctx, model, d)
	}
}

func (o GatewayVerificationOptions) checkLegacyDeployment(ctx context.Context, deployment MeasuredDeployment) error {
	return checkLegacyDeployment(ctx, o.DeploymentVerifier, deployment)
}

func (o ModelVerificationOptions) checkLegacyDeployment(ctx context.Context, deployment MeasuredDeployment) error {
	return checkLegacyDeployment(ctx, o.DeploymentVerifier, deployment)
}

func checkLegacyDeployment(ctx context.Context, verify DeploymentVerifier, deployment MeasuredDeployment) error {
	if verify == nil {
		return nil
	}
	if err := verify(ctx, cloneDeployment(deployment)); err != nil {
		return failure("policy.deployment_rejected", err)
	}
	return nil
}
