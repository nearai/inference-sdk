package nearai

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestLegacyVerifySharesSession(t *testing.T) {
	f := newFakeCloud(t)
	c, _ := fakeClient(t, f, nil)
	first, err := c.VerifyDeployment(t.Context(), "canonical/model")
	if err != nil {
		t.Fatal(err)
	}
	cached, err := c.Verify(t.Context(), "canonical/model")
	if err != nil || first.Gateway.Report.Nonce != cached.Gateway.Report.Nonce {
		t.Fatalf("verify did not reuse preflight: %v", err)
	}
	fresh, err := c.VerifyWithOptions(t.Context(), "canonical/model", VerifyOptions{ForceRefresh: true})
	if err != nil || first.Gateway.Report.Nonce == fresh.Gateway.Report.Nonce {
		t.Fatalf("verify did not refresh: %v", err)
	}
}

func TestLegacyDeploymentCallbacks(t *testing.T) {
	const model = "canonical/model"
	for _, reject := range []string{"none", "gateway verifier", "model verifier", "top level"} {
		t.Run("reject "+reject, func(t *testing.T) {
			f := newFakeCloud(t)
			f.tee = true
			var calls []string
			rejected := errors.New("rejected")
			check := func(name string) error {
				calls = append(calls, name)
				if reject == name {
					return rejected
				}
				return nil
			}
			c, _ := fakeClient(t, f, func(o *InferenceOptions) {
				// Legacy model checks still run before the GPU requirement.
				o.ModelVerification.Policy.RequireGPUEvidence = reject != "none"
				o.GatewayVerification.DeploymentVerifier = func(context.Context, MeasuredDeployment) error {
					return check("gateway verifier")
				}
				o.GatewayVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error {
					return check("gateway policy")
				}
				o.ModelVerification.DeploymentVerifier = func(context.Context, MeasuredDeployment) error {
					return check("model verifier")
				}
				o.DeploymentPolicy = func(_ context.Context, id string, _ MeasuredDeployment) error {
					if id != model {
						t.Errorf("wrong model %q", id)
					}
					return check("top level")
				}
				o.ModelVerification.Policy.Deployment = func(context.Context, string, MeasuredDeployment) error {
					return check("model policy")
				}
			})
			_, err := c.VerifyDeployment(t.Context(), model)
			want := []string{"gateway verifier", "gateway policy", "model verifier", "top level", "model policy"}
			if reject != "none" {
				requireCode(t, err, "policy.deployment_rejected")
				if !errors.Is(err, rejected) {
					t.Fatal("lost rejection cause")
				}
				want = want[:slices.Index(want, reject)+1]
			} else if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(calls, want) {
				t.Fatalf("got %v, want %v", calls, want)
			}
		})
	}
}

func TestLegacyDeploymentVerifierWithCollateral(t *testing.T) {
	a, q, _ := attestationFixture(t, Ed25519)
	o := VerificationOptions{
		Collateral:         &ModelCollateral{CPU: localFixtureQuote{q}},
		DeploymentVerifier: func(context.Context, MeasuredDeployment) error { return errors.New("denied") },
	}
	_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, o)
	requireCode(t, err, "policy.deployment_rejected")
}

func TestLegacyDeploymentVerifierWithSNP(t *testing.T) {
	a, result := customSNPFixture(t)
	var opts VerificationOptions
	opts.CPU.AMD = func(context.Context, SNPReportEvidence) (SNPReportVerificationResult, error) {
		return result, nil
	}
	opts.DeploymentVerifier = func(context.Context, MeasuredDeployment) error { return errors.New("untrusted image") }
	_, err := VerifyModelAttestation(t.Context(), a, ClientBinding{Nonce: a.Nonce}, opts)
	requireCode(t, err, "policy.deployment_rejected")
}
