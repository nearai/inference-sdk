package dcap

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
)

// PCSResponse retains the original bytes needed for offline verification.
type PCSResponse struct {
	Body    []byte
	Headers http.Header
}

type RawCollateral struct {
	PCKCRL, TCBInfo, QEIdentity PCSResponse
	RootCACRL                   []byte
	PCKCertificate              *PCSResponse
}

// GetCollateral uses one downloader for all resources selected by this quote.
func GetCollateral(pccsURL string, q *Quote, get func(string) (PCSResponse, error)) (*RawCollateral, error) {
	var raw RawCollateral
	var err error
	pckChain := q.CertChainPEM
	switch q.CertType {
	case 5: // Embedded PCK chain.
	case 2, 3:
		if q.CertPCESVN == nil {
			return nil, fmt.Errorf("dcap: missing encrypted PPID params")
		}
		cert, err := get(pckCertificateURL(pccsURL, q))
		if err != nil {
			return nil, err
		}
		raw.PCKCertificate = &cert
		pckChain, err = DecodePCKCertificate(q, cert.Headers, cert.Body)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("dcap: unsupported cert_type %d", q.CertType)
	}
	fmspc, ca, err := extractFMSPCAndCA(pckChain)
	if err != nil {
		return nil, fmt.Errorf("dcap: failed to extract FMSPC/CA: %w", err)
	}
	endpoints := newPcsEndpoints(pccsURL, q.QuoteType == "SGX", fmspc, ca)
	if raw.PCKCRL, err = get(endpoints.urlPCKCRL()); err != nil {
		return nil, err
	}
	if raw.TCBInfo, err = get(endpoints.urlTCB()); err != nil {
		return nil, err
	}
	if raw.QEIdentity, err = get(endpoints.urlQEIdentity()); err != nil {
		return nil, err
	}
	if !endpoints.isPCS() {
		if crl, err := get(endpoints.urlRootCACRL()); err == nil {
			if decoded, err := hex.DecodeString(string(crl.Body)); err == nil && len(decoded) > 0 {
				raw.RootCACRL = crl.Body
				return &raw, nil
			}
			if len(crl.Body) > 0 && crl.Body[0] == 0x30 {
				raw.RootCACRL = crl.Body
				return &raw, nil
			}
		}
	}
	target, err := rootCRLURL(raw.QEIdentity.Headers)
	if err != nil {
		return nil, err
	}
	root, err := get(target)
	if err != nil {
		return nil, err
	}
	raw.RootCACRL = root.Body
	return &raw, nil
}

func rootCRLURL(headers http.Header) (string, error) {
	chain, err := IssuerChain(headers, "SGX-Enclave-Identity-Issuer-Chain")
	if err != nil {
		return "", err
	}
	certs := parsePEMCerts([]byte(chain))
	if len(certs) == 0 {
		return "", fmt.Errorf("no certificates in QE identity issuer chain")
	}
	target, err := extractCRLURL(certs[len(certs)-1])
	if err != nil {
		return "", err
	}
	// A distribution point comes from unverified data. Only contact Intel's CRL service.
	u, err := url.Parse(target)
	if err != nil || u.Hostname() != "certificates.trustedservices.intel.com" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || (u.Port() != "" && u.Port() != "443" && u.Port() != "80") {
		return "", fmt.Errorf("untrusted root CA CRL URL")
	}
	u.Scheme = "https"
	return u.String(), nil
}
