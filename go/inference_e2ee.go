package nearai

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"unicode/utf8"

	"filippo.io/edwards25519"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// E2EEModelKey pairs the model's signing algorithm with its public key.
type E2EEModelKey struct {
	SigningAlgo SigningAlgo
	PublicKey   string
}

type e2eeKey struct {
	algo   SigningAlgo
	public string
	secret []byte
}

func newE2EEKey(algo SigningAlgo) (e2eeKey, error) {
	if algo == ECDSA {
		key, e := secp.GeneratePrivateKey()
		if e != nil {
			return e2eeKey{}, e
		}
		return e2eeKey{algo, hex.EncodeToString(key.PubKey().SerializeUncompressed()[1:]), key.Serialize()}, nil
	}
	if algo != Ed25519 {
		return e2eeKey{}, failure("input.invalid", nil)
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e2eeKey{}, e
	}
	h := sha512.Sum512(priv.Seed())
	secret := append([]byte(nil), h[:32]...)
	secret[0] &= 248
	secret[31] &= 127
	secret[31] |= 64
	return e2eeKey{algo, hex.EncodeToString(pub), secret}, nil
}

func deriveKey(shared []byte, algo SigningAlgo) ([]byte, error) {
	return deriveHKDFSHA256(shared, nil, []byte(string(algo)+"_encryption"))
}

func deriveHKDFSHA256(ikm, salt, info []byte) ([]byte, error) {
	key := make([]byte, 32)
	_, e := io.ReadFull(hkdf.New(sha256.New, ikm, salt, info), key)
	return key, e
}

func isAllZero32(b []byte) bool {
	var zero [32]byte
	return len(b) == 32 && subtle.ConstantTimeCompare(b, zero[:]) == 1
}

func symmetricAEAD(algo SigningAlgo, key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, failure("e2ee.decryption_failed", nil)
	}
	switch algo {
	case Ed25519:
		return chacha20poly1305.NewX(key)
	case ECDSA:
		block, e := aes.NewCipher(key)
		if e != nil {
			return nil, e
		}
		return cipher.NewGCM(block)
	default:
		return nil, failure("e2ee.decryption_failed", nil)
	}
}

func canonicalReplyKey(algo SigningAlgo, replyPublic string) (byte, []byte, error) {
	public, err := unhex(replyPublic)
	if err != nil {
		return 0, nil, err
	}
	switch algo {
	case ECDSA:
		if len(public) == 64 {
			public = append([]byte{4}, public...)
		}
		if len(public) != 65 || public[0] != 4 {
			return 0, nil, failure("e2ee.model_public_key_invalid", nil)
		}
		if _, err = secp.ParsePubKey(public); err != nil {
			return 0, nil, err
		}
		return 1, public, nil
	case Ed25519:
		if _, err = new(edwards25519.Point).SetBytes(public); err != nil {
			return 0, nil, err
		}
		return 2, public, nil
	default:
		return 0, nil, failure("e2ee.model_public_key_invalid", nil)
	}
}

func requestAAD(algo SigningAlgo, replyPublic string) ([]byte, error) {
	suite, public, err := canonicalReplyKey(algo, replyPublic)
	if err != nil {
		return nil, err
	}
	aad := append([]byte("nearai-e2ee-request-v3"), suite)
	return append(aad, public...), nil
}

func encryptText(text string, key E2EEModelKey) (string, error) {
	return encryptTextWithAAD(text, key, nil)
}

func fieldAAD(aad []byte, field string) []byte {
	if len(aad) == 0 {
		return nil
	}
	result := make([]byte, 0, len(aad)+1+len(field))
	result = append(result, aad...)
	result = append(result, 0)
	return append(result, field...)
}

func encryptTextWithAAD(text string, key E2EEModelKey, aad []byte) (string, error) {
	return encryptBytesWithAAD([]byte(text), key, aad)
}

func encryptBytesWithAAD(plaintext []byte, key E2EEModelKey, aad []byte) (string, error) {
	ct, _, err := encryptBytesWithAADAndSharedSecret(plaintext, key, aad)
	return ct, err
}

func encryptBytesWithAADAndSharedSecret(plaintext []byte, key E2EEModelKey, aad []byte) (string, []byte, error) {
	pub, e := unhex(key.PublicKey)
	if e != nil {
		return "", nil, failure("e2ee.model_public_key_invalid", e)
	}
	var prefix, shared []byte
	var aead cipher.AEAD
	switch key.SigningAlgo {
	case Ed25519:
		point, e := new(edwards25519.Point).SetBytes(pub)
		if e != nil {
			return "", nil, failure("e2ee.model_public_key_invalid", e)
		}
		target, e := ecdh.X25519().NewPublicKey(point.BytesMontgomery())
		if e != nil {
			return "", nil, e
		}
		ephemeral, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			return "", nil, e
		}
		shared, e = ephemeral.ECDH(target)
		if e != nil || isAllZero32(shared) {
			return "", nil, failure("e2ee.model_public_key_invalid", e)
		}
		prefix = ephemeral.PublicKey().Bytes()
		derived, e := deriveKey(shared, Ed25519)
		if e != nil {
			return "", nil, e
		}
		aead, e = chacha20poly1305.NewX(derived)
		if e != nil {
			return "", nil, e
		}
	case ECDSA:
		if len(pub) == 64 {
			pub = append([]byte{4}, pub...)
		}
		target, e := secp.ParsePubKey(pub)
		if e != nil || len(pub) != 65 {
			return "", nil, failure("e2ee.model_public_key_invalid", e)
		}
		ephemeral, e := secp.GeneratePrivateKey()
		if e != nil {
			return "", nil, e
		}
		shared = secp.GenerateSharedSecret(ephemeral, target)
		prefix = ephemeral.PubKey().SerializeUncompressed()
		derived, e := deriveKey(shared, ECDSA)
		if e != nil {
			return "", nil, e
		}
		block, e := aes.NewCipher(derived)
		if e != nil {
			return "", nil, e
		}
		aead, e = cipher.NewGCM(block)
		if e != nil {
			return "", nil, e
		}
	default:
		return "", nil, failure("e2ee.model_public_key_invalid", nil)
	}
	n := make([]byte, aead.NonceSize())
	if _, e = rand.Read(n); e != nil {
		return "", nil, e
	}
	out := append(prefix, n...)
	out = aead.Seal(out, n, plaintext, aad)
	return hex.EncodeToString(out), shared, nil
}

func decryptText(text string, key e2eeKey) (string, error) {
	return decryptTextWithAAD(text, key, nil)
}

func decryptTextWithAAD(text string, key e2eeKey, aad []byte) (string, error) {
	if text == "" {
		return "", nil
	}
	plaintext, err := decryptBytesWithAAD(text, key, aad)
	if err != nil || !utf8.Valid(plaintext) {
		return "", failure("e2ee.decryption_failed", err)
	}
	return string(plaintext), nil
}

func decryptBytesWithAAD(text string, key e2eeKey, aad []byte) ([]byte, error) {
	pt, _, err := decryptBytesWithAADAndSharedSecret(text, key, aad)
	return pt, err
}

func decryptBytesWithAADAndSharedSecret(text string, key e2eeKey, aad []byte) ([]byte, []byte, error) {
	if text == "" {
		return nil, nil, failure("e2ee.decryption_failed", nil)
	}
	raw, e := unhex(text)
	if e != nil {
		return nil, nil, failure("e2ee.decryption_failed", e)
	}
	prefix, nonceSize := 32, 24
	if key.algo == ECDSA {
		prefix, nonceSize = 65, 12
	}
	if len(raw) < prefix+nonceSize+16 {
		return nil, nil, failure("e2ee.decryption_failed", nil)
	}
	var shared []byte
	var aead cipher.AEAD
	if key.algo == Ed25519 {
		pub, e := ecdh.X25519().NewPublicKey(raw[:prefix])
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		priv, e := ecdh.X25519().NewPrivateKey(key.secret)
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		shared, e = priv.ECDH(pub)
		if e != nil || isAllZero32(shared) {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		derived, e := deriveKey(shared, Ed25519)
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		aead, e = chacha20poly1305.NewX(derived)
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
	} else {
		if raw[0] != 4 {
			return nil, nil, failure("e2ee.decryption_failed", nil)
		}
		pub, e := secp.ParsePubKey(raw[:prefix])
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		shared = secp.GenerateSharedSecret(secp.PrivKeyFromBytes(key.secret), pub)
		derived, e := deriveKey(shared, ECDSA)
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		block, e := aes.NewCipher(derived)
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
		aead, e = cipher.NewGCM(block)
		if e != nil {
			return nil, nil, failure("e2ee.decryption_failed", e)
		}
	}
	plaintext, e := aead.Open(nil, raw[prefix:prefix+nonceSize], raw[prefix+nonceSize:], aad)
	if e != nil {
		return nil, nil, failure("e2ee.decryption_failed", e)
	}
	return plaintext, shared, nil
}
