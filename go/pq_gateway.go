package nearai

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
)

// PQGatewayKey is bound to a gateway quote by VerifyPQGatewayBinding.
type PQGatewayKey struct {
	public    *mldsa.PublicKey
	algorithm string
	address   string
}

// VerifyPQGatewayBinding takes gateway_attestation JSON and the report data
// extracted by an independent quote verifier. Supply the original challenge
// and, when requested, the verified TLS peer's SPKI digest.
func VerifyPQGatewayBinding(algorithm string, report json.RawMessage, nonce, tls, reportData []byte) (*PQGatewayKey, error) {
	var evidence struct {
		Algorithm   string  `json:"signing_algo"`
		Address     string  `json:"signing_address"`
		Public      string  `json:"signing_public_key"`
		Nonce       string  `json:"request_nonce"`
		Fingerprint *string `json:"tls_cert_fingerprint"`
	}
	if json.Unmarshal(report, &evidence) != nil || len(nonce) != 32 || evidence.Algorithm != algorithm ||
		evidence.Nonce != hex.EncodeToString(nonce) || (tls == nil) != (evidence.Fingerprint == nil) ||
		(tls != nil && (len(tls) != 32 || *evidence.Fingerprint != hex.EncodeToString(tls))) {
		return nil, errPQ
	}
	params := mldsa.MLDSA65()
	if algorithm == "ml-dsa-87" {
		params = mldsa.MLDSA87()
	} else if algorithm != "ml-dsa-65" {
		return nil, errPQ
	}
	key, err := hex.DecodeString(evidence.Public)
	if err != nil || evidence.Address != pqDigest(key) {
		return nil, errPQ
	}
	public, err := mldsa.NewPublicKey(params, key)
	if err != nil {
		return nil, errPQ
	}

	hash := sha512.New()
	hash.Write([]byte("nearai-gateway-key-v1\x00" + algorithm + "\x00"))
	hash.Write(key)
	if tls != nil {
		hash.Write([]byte{1})
		hash.Write(tls)
	} else {
		hash.Write([]byte{0})
	}
	hash.Write(nonce)
	if !bytes.Equal(hash.Sum(nil), reportData) {
		return nil, errPQ
	}
	return &PQGatewayKey{public: public, algorithm: algorithm, address: evidence.Address}, nil
}

// VerifyReceipt authenticates the original body bytes, including SSE framing.
func (k *PQGatewayKey) VerifyReceipt(id string, request, response []byte, receipt json.RawMessage) error {
	var r struct {
		Algorithm string `json:"signing_algo"`
		Address   string `json:"signing_address"`
		Kind      string `json:"signature_kind"`
		Signature string
		Text      string
	}
	if k == nil || k.public == nil || json.Unmarshal(receipt, &r) != nil || r.Algorithm != k.algorithm || r.Address != k.address || r.Kind != "gateway" {
		return errPQ
	}

	req, res := sha256.Sum256(request), sha256.Sum256(response)
	expected, err := pqJSON([]string{"nearai-gateway-receipt-v1", k.algorithm, k.address, id, hex.EncodeToString(req[:]), hex.EncodeToString(res[:])})
	if err != nil || string(expected) != r.Text {
		return errPQ
	}
	signature, err := hex.DecodeString(r.Signature)
	if err != nil || mldsa.Verify(k.public, expected, signature, nil) != nil {
		return errPQ
	}
	return nil
}

// VerifyPQGatewayAttestation applies the configured quote and deployment policy before binding the key.
func VerifyPQGatewayAttestation(ctx context.Context, algorithm string, report json.RawMessage, nonce, tls []byte, o VerificationOptions) (*PQGatewayKey, error) {
	a, err := decodeEvidence(report, false)
	if err != nil {
		return nil, err
	}
	q, err := verifyQuote(ctx, a.IntelQuote, o)
	if err != nil {
		return nil, err
	}
	if !sameHex(a.ReportedQuoteData, hex.EncodeToString(q.ReportData)) {
		return nil, errPQ
	}
	key, err := VerifyPQGatewayBinding(algorithm, report, nonce, tls, q.ReportData)
	if err != nil {
		return nil, err
	}
	d, err := verifyDstackDeployment(a, q)
	if err != nil {
		return nil, err
	}
	if _, err = runDeploymentVerifier(ctx, d, o.DeploymentVerifier); err != nil {
		return nil, err
	}
	return key, nil
}
