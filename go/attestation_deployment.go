package nearai

import "context"

func unsupportedDeploymentPolicy() error {
	return &Error{Code: "input.invalid", Details: map[string]any{
		"field": "Policy.Deployment", "reason": "unsupported_policy",
	}}
}

// Single-report verification only consumes hardware policy. Deployment checks
// run here, where the caller's requested model ID is available.
func checkDeployment(ctx context.Context, check func(context.Context, string, MeasuredDeployment) error, model string, deployment MeasuredDeployment) error {
	if check == nil {
		return nil
	}
	if err := check(ctx, model, cloneDeployment(deployment)); err != nil {
		return failure("policy.deployment_rejected", err)
	}
	return nil
}
