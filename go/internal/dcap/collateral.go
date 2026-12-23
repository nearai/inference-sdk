package dcap

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// pcsEndpoints constructs PCCS/PCS API URLs.
type pcsEndpoints struct {
	baseURL string
	tee     string // "sgx" or "tdx"
	fmspc   string
	ca      string
}

func newPcsEndpoints(baseURL string, forSGX bool, fmspc, ca string) pcsEndpoints {
	tee := "tdx"
	if forSGX {
		tee = "sgx"
	}
	base := strings.TrimRight(baseURL, "/")
	base = strings.TrimSuffix(base, "/sgx/certification/v4")
	base = strings.TrimSuffix(base, "/tdx/certification/v4")
	return pcsEndpoints{baseURL: base, tee: tee, fmspc: fmspc, ca: ca}
}

func (e *pcsEndpoints) isPCS() bool {
	return strings.HasPrefix(e.baseURL, IntelPCSURL)
}

func (e *pcsEndpoints) mkURL(tee, path string) string {
	return fmt.Sprintf("%s/%s/certification/v4/%s", e.baseURL, tee, path)
}

func (e *pcsEndpoints) urlPCKCRL() string {
	return e.mkURL("sgx", fmt.Sprintf("pckcrl?ca=%s&encoding=der", e.ca))
}

func (e *pcsEndpoints) urlRootCACRL() string {
	return e.mkURL("sgx", "rootcacrl")
}

func (e *pcsEndpoints) urlTCB() string {
	return e.mkURL(e.tee, fmt.Sprintf("tcb?fmspc=%s", e.fmspc))
}

func (e *pcsEndpoints) urlQEIdentity() string {
	return e.mkURL(e.tee, "qe/identity?update=standard")
}

// IssuerChain decodes the original PCS issuer header from either source.
func IssuerChain(headers http.Header, names ...string) (string, error) {
	for _, name := range names {
		for key, values := range headers {
			if strings.EqualFold(key, name) && len(values) > 0 && values[0] != "" {
				chain, err := url.PathUnescape(values[0])
				if err != nil {
					return "", err
				}
				// Form encoders use + for delimiter spaces. A + in the base64 payload is data.
				chain = strings.ReplaceAll(chain, "-----BEGIN+CERTIFICATE-----", "-----BEGIN CERTIFICATE-----")
				chain = strings.ReplaceAll(chain, "-----END+CERTIFICATE-----", "-----END CERTIFICATE-----")
				return chain, nil
			}
		}
	}
	return "", fmt.Errorf("missing header %q", names[0])
}

// extractCRLURL extracts the CRL Distribution Point URL from a DER certificate.
func extractCRLURL(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("failed to parse certificate: %w", err)
	}
	if len(cert.CRLDistributionPoints) > 0 {
		return cert.CRLDistributionPoints[0], nil
	}
	return "", fmt.Errorf("no CRL distribution point found")
}

// extractFMSPCAndCA extracts FMSPC and CA type from a PEM certificate chain.
func extractFMSPCAndCA(pemChain string) (fmspc string, ca string, err error) {
	ext, err := ParsePCKExtensionFromPEM([]byte(pemChain))
	if err != nil {
		return "", "", fmt.Errorf("failed to parse PCK extension: %w", err)
	}
	fmspc = strings.ToUpper(hex.EncodeToString(ext.FMSPC))

	// Determine CA type from issuer of the leaf cert
	block, _ := pem.Decode([]byte(pemChain))
	if block == nil {
		return "", "", fmt.Errorf("failed to decode PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("failed to parse leaf certificate: %w", err)
	}
	issuer := cert.Issuer.String()
	if strings.Contains(issuer, "Platform") {
		ca = "platform"
	} else {
		ca = "processor"
	}
	return fmspc, ca, nil
}

// parsePEMCerts parses all DER certificates from a PEM chain.
func parsePEMCerts(pemData []byte) [][]byte {
	var certs [][]byte
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certs = append(certs, block.Bytes)
		}
	}
	return certs
}

// tcbInfoResponse matches the JSON structure from PCCS.
type tcbInfoResponse struct {
	TCBInfo   json.RawMessage `json:"tcbInfo"`
	Signature string          `json:"signature"`
}

// qeIdentityResponse matches the JSON structure from PCCS.
type qeIdentityResponse struct {
	EnclaveIdentity json.RawMessage `json:"enclaveIdentity"`
	Signature       string          `json:"signature"`
}

// DecodePCKCertificate checks the selected TCB before joining a PCS leaf and issuer chain.
func DecodePCKCertificate(q *Quote, headers http.Header, body []byte) (string, error) {
	if q.CertPCESVN == nil || len(q.CertCPUSVN) != 16 {
		return "", fmt.Errorf("expected an encrypted PPID quote")
	}
	for name, values := range headers {
		if !strings.EqualFold(name, "SGX-TCBm") {
			continue
		}
		if len(values) != 1 {
			return "", fmt.Errorf("invalid SGX-TCBm header")
		}
		level, err := hex.DecodeString(values[0])
		if err != nil || len(level) != 18 {
			return "", fmt.Errorf("invalid SGX-TCBm header")
		}
		if !bytes.Equal(q.CertCPUSVN, level[:16]) || *q.CertPCESVN != binary.LittleEndian.Uint16(level[16:]) {
			return "", fmt.Errorf("SGX-TCBm does not match quote CPU and PCE versions")
		}
	}
	chain, err := IssuerChain(headers, "SGX-PCK-Certificate-Issuer-Chain")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)) + "\n" + chain, nil
}

func pckCertificateURL(pccsURL string, q *Quote) string {
	qeid := strings.ToUpper(hex.EncodeToString(q.QEID))
	encryptedPPID := strings.ToUpper(hex.EncodeToString(q.EncryptedPPID))
	cpusvn := strings.ToUpper(hex.EncodeToString(q.CertCPUSVN))
	pcesvn := strings.ToUpper(hex.EncodeToString([]byte{byte(*q.CertPCESVN), byte(*q.CertPCESVN >> 8)}))
	pceid := strings.ToUpper(hex.EncodeToString(q.CertPCEID))

	base := strings.TrimRight(pccsURL, "/")
	base = strings.TrimSuffix(base, "/sgx/certification/v4")
	base = strings.TrimSuffix(base, "/tdx/certification/v4")
	return fmt.Sprintf("%s/sgx/certification/v4/pckcert?qeid=%s&encrypted_ppid=%s&cpusvn=%s&pcesvn=%s&pceid=%s",
		base, qeid, encryptedPPID, cpusvn, pcesvn, pceid)
}

// DecodeCollateral preserves the original signed JSON in the TCB and QE documents.
func DecodeCollateral(pckCRLIssuerChain, tcbInfoIssuerChain, qeIdentityIssuerChain string, rootCACRL, pckCRL, rawTCBInfo, rawQEIdentity []byte) (*QuoteCollateralV3, error) {
	// Parse TCB Info JSON
	var tcbInfoResp tcbInfoResponse
	if err := json.Unmarshal(rawTCBInfo, &tcbInfoResp); err != nil {
		return nil, fmt.Errorf("failed to parse TCB info JSON: %w", err)
	}
	tcbInfoSig, err := hex.DecodeString(tcbInfoResp.Signature)
	if err != nil {
		return nil, fmt.Errorf("TCB info signature is not valid hex: %w", err)
	}

	// Parse QE Identity JSON
	var qeIdentityResp qeIdentityResponse
	if err := json.Unmarshal(rawQEIdentity, &qeIdentityResp); err != nil {
		return nil, fmt.Errorf("failed to parse QE identity JSON: %w", err)
	}
	qeIdentitySig, err := hex.DecodeString(qeIdentityResp.Signature)
	if err != nil {
		return nil, fmt.Errorf("QE identity signature is not valid hex: %w", err)
	}

	return &QuoteCollateralV3{
		PCKCRLIssuerChain:     pckCRLIssuerChain,
		RootCACRL:             rootCACRL,
		PCKCRL:                pckCRL,
		TCBInfoIssuerChain:    tcbInfoIssuerChain,
		TCBInfo:               string(tcbInfoResp.TCBInfo),
		TCBInfoSignature:      tcbInfoSig,
		QEIdentityIssuerChain: qeIdentityIssuerChain,
		QEIdentity:            string(qeIdentityResp.EnclaveIdentity),
		QEIdentitySignature:   qeIdentitySig,
	}, nil
}
