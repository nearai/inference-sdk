package nearai

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/nearai/inference-sdk/go/internal/snp_tdx_verifier"
)

const amdKDSAPIURL = "https://kdsintf.amd.com"

func fetchAMDCollateral(ctx context.Context, report snptdxverifier.SNPReport, kdsURL string) (*AMDSNPCollateral, error) {
	if kdsURL == "" {
		kdsURL = amdKDSAPIURL
	}
	if err := validateVerifierURL(kdsURL, "kdsURL", false); err != nil {
		return nil, err
	}
	paths, err := snptdxverifier.SNPCollateralPaths(ctx, report)
	if err != nil {
		return nil, failure("quote.verification_failed", err)
	}
	kds := newSNPCollateralClient()
	raw, err := snptdxverifier.GetCollateral(ctx, strings.TrimRight(kdsURL, "/"), paths, func(ctx context.Context, target string) ([]byte, error) {
		entry, err := kds.fetch(ctx, target)
		if err != nil {
			return nil, err
		}
		return hex.DecodeString(entry.value)
	})
	if err != nil {
		return nil, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
	}
	return &AMDSNPCollateral{CRL: raw.CRL, VCEK: raw.VCEK, Chain: raw.Chain}, nil
}

// AMDSNPCollateral holds raw KDS bodies. Supply VCEK and Chain only for reports without certificates.
type AMDSNPCollateral struct {
	CRL, VCEK, Chain []byte
}

func (*AMDSNPCollateral) localQuote(context.Context, string) (QuoteVerificationResult, error) {
	return QuoteVerificationResult{}, invalidCollateral("collateral.cpu", errors.New("expected Intel TDX collateral"))
}

// CreateDefaultAMDCPUVerifier verifies AMD SEV-SNP reports using the trusted AMD roots.
// Omit the base URL to use AMD's KDS endpoint.
func CreateDefaultAMDCPUVerifier(url ...string) AMDCPUVerifier {
	kdsURL, err := verifierOption(url, "kdsURL")
	if err != nil {
		return func(context.Context, SNPReportEvidence) (SNPReportVerificationResult, error) {
			return SNPReportVerificationResult{}, err
		}
	}
	if kdsURL == "" {
		kdsURL = amdKDSAPIURL
	}
	kdsURL = strings.TrimRight(kdsURL, "/")
	amdKDS := newSNPCollateralClient()
	return func(ctx context.Context, evidence SNPReportEvidence) (SNPReportVerificationResult, error) {
		if err := validateVerifierURL(kdsURL, "kdsURL", false); err != nil {
			return SNPReportVerificationResult{}, err
		}
		report := snptdxverifier.SNPReport(evidence)
		paths, err := snptdxverifier.SNPCollateralPaths(ctx, report)
		if err != nil {
			return SNPReportVerificationResult{}, failure("quote.verification_failed", err)
		}
		entries, err := snptdxverifier.GetCollateral(ctx, kdsURL, paths, amdKDS.fetch)
		if err != nil {
			return SNPReportVerificationResult{}, &Error{Code: "quote.collateral_unavailable", Retryable: true, Cause: err}
		}
		collateral := snptdxverifier.Collateral[string]{
			CRL: entries.CRL.value, VCEK: entries.VCEK.value, Chain: entries.Chain.value,
		}
		claims, err := snptdxverifier.VerifySNPReport(ctx, report, collateral, time.Now().Unix())
		if err != nil {
			amdKDS.evictExpiredCRL(entries.CRL, err)
			return SNPReportVerificationResult{}, failure("quote.verification_failed", err)
		}
		amdKDS.cacheVerified(entries.CRL, entries.VCEK, entries.Chain)
		return snpResult(claims)
	}
}

func (m *AMDSNPCollateral) localSNPReport(ctx context.Context, evidence SNPReportEvidence) (SNPReportVerificationResult, error) {
	detached := len(evidence.CertChain) == 0
	if m == nil || len(m.CRL) == 0 ||
		(detached && (len(m.VCEK) == 0 || len(m.Chain) == 0)) ||
		(!detached && (m.VCEK != nil || m.Chain != nil)) {
		return SNPReportVerificationResult{}, invalidCollateral("collateral.cpu", errors.New("invalid AMD SNP collateral"))
	}
	collateral := snptdxverifier.Collateral[string]{
		CRL:   hex.EncodeToString(m.CRL),
		VCEK:  hex.EncodeToString(m.VCEK),
		Chain: hex.EncodeToString(m.Chain),
	}
	claims, err := snptdxverifier.VerifySNPReport(ctx, snptdxverifier.SNPReport(evidence), collateral, time.Now().Unix())
	if err != nil {
		return SNPReportVerificationResult{}, failure("quote.verification_failed", err)
	}
	return snpResult(claims)
}

func snpResult(claims map[string]string) (SNPReportVerificationResult, error) {
	reportData, err := hexSize(claims["report_data"], 64)
	if err != nil {
		return SNPReportVerificationResult{}, failure("quote.invalid_result", err)
	}
	hostData, err := hexSize(claims["host_data"], 32)
	if err != nil {
		return SNPReportVerificationResult{}, failure("quote.invalid_result", err)
	}
	measurement, err := hexSize(claims["measurement"], 48)
	if err != nil {
		return SNPReportVerificationResult{}, failure("quote.invalid_result", err)
	}
	return SNPReportVerificationResult{ReportData: reportData, HostData: hostData, Measurement: measurement}, nil
}
