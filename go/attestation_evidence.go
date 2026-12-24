package nearai

import (
	"bytes"
	"errors"
)

func verifiedReport(a Attestation, q QuoteVerificationResult, events runtimeEvidence) VerifiedAttestation {
	return VerifiedAttestation{
		BootMeasurements: q.BootMeasurements.clone(),
		Report:           a,
		Signer:           a.Signer,
		TCBStatus:        q.TCBStatus,
		AdvisoryIDs:      append([]string(nil), q.AdvisoryIDs...),
		Deployment:       MeasuredDeployment{AppCompose: a.AppCompose, RuntimeMeasurements: events.measurements()},
		ModelName:        a.ModelName,
		InstanceID:       a.InstanceID,
	}
}

// Attach a snapshot to this caller's error without changing a shared verifier error.
func withEvidence(err error, evidence AttestationVerificationResult) error {
	var sdk *Error
	if !errors.As(err, &sdk) {
		return err
	}
	copy := *sdk
	partial := cloneResult(evidence)
	copy.PartialResult = &partial
	return &copy
}

func (boot TDXBootMeasurements) clone() TDXBootMeasurements {
	boot.MRTD = bytes.Clone(boot.MRTD)
	boot.RTMR0 = bytes.Clone(boot.RTMR0)
	boot.RTMR1 = bytes.Clone(boot.RTMR1)
	boot.RTMR2 = bytes.Clone(boot.RTMR2)
	return boot
}

func cloneAttestation(a VerifiedAttestation) VerifiedAttestation {
	a.BootMeasurements = a.BootMeasurements.clone()
	a.AdvisoryIDs = append([]string(nil), a.AdvisoryIDs...)
	a.Deployment = cloneDeployment(a.Deployment)
	a.Report.EventLog = bytes.Clone(a.Report.EventLog)
	if payload := a.Report.NvidiaPayload; payload != nil {
		value := *payload
		a.Report.NvidiaPayload = &value
	}
	if source := a.Report.ComposeManagerAttestation; source != nil {
		manager := *source
		manager.EventLog = bytes.Clone(source.EventLog)
		manager.Actions = cloneActions(source.Actions)
		a.Report.ComposeManagerAttestation = &manager
	}
	return a
}

func cloneResult(r AttestationVerificationResult) AttestationVerificationResult {
	if r.Gateway != nil {
		v := cloneAttestation(*r.Gateway)
		r.Gateway = &v
	}
	r.Models = cloneAttestations(r.Models)
	r.OHTTPKeyConfig = bytes.Clone(r.OHTTPKeyConfig)
	return r
}

func cloneAttestations(items []VerifiedAttestation) []VerifiedAttestation {
	out := append([]VerifiedAttestation(nil), items...)
	for i := range out {
		out[i] = cloneAttestation(out[i])
	}
	return out
}
