package provenance

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
)

const pkixRSAMinimumBits = 2048

func hashBytes(h crypto.Hash, data []byte) ([]byte, error) {
	switch h {
	case crypto.SHA256:
		sum := sha256.Sum256(data)
		return sum[:], nil
	case crypto.SHA384:
		sum := sha512.Sum384(data)
		return sum[:], nil
	case crypto.SHA512:
		sum := sha512.Sum512(data)
		return sum[:], nil
	default:
		return nil, fmt.Errorf("unsupported hash algorithm %v", h)
	}
}

// defaultPublicKeyHash returns the canonical signature digest algorithm for pub
// (0 for pure Ed25519, which hashes internally).
func defaultPublicKeyHash(pub crypto.PublicKey) (crypto.Hash, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return 0, errors.New("nil ECDSA public key")
		}
		switch k.Curve {
		case elliptic.P256():
			return crypto.SHA256, nil
		case elliptic.P384():
			return crypto.SHA384, nil
		case elliptic.P521():
			return crypto.SHA512, nil
		default:
			return 0, fmt.Errorf("unsupported ECDSA curve %q", k.Curve.Params().Name)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return 0, fmt.Errorf("invalid Ed25519 public key length %d", len(k))
		}
		return 0, nil
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < pkixRSAMinimumBits {
			return 0, fmt.Errorf("RSA public key below %d-bit minimum", pkixRSAMinimumBits)
		}
		return crypto.SHA256, nil
	default:
		return 0, fmt.Errorf("unsupported public key type %T", pub)
	}
}

// verifyPublicKeySignature verifies sig over message using pub. If hashOverride
// is non-zero, ECDSA/RSA signatures hash message with hashOverride. Otherwise
// the key's canonical hash is used. Pure Ed25519 verifies directly over message.
func verifyPublicKeySignature(pub crypto.PublicKey, message, sig []byte, hashOverride crypto.Hash, rsaPSS bool) error {
	defaultHash, err := defaultPublicKeyHash(pub)
	if err != nil {
		return err
	}
	h := defaultHash
	if hashOverride != 0 {
		h = hashOverride
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest, err := hashBytes(h, message)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("ECDSA signature verification failed")
		}
		return nil
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize {
			return errors.New("Ed25519 signature verification failed")
		}
		switch h {
		case 0:
			if !ed25519.Verify(k, message, sig) {
				return errors.New("Ed25519 signature verification failed")
			}
			return nil
		case crypto.SHA512:
			digest := sha512.Sum512(message)
			if err := ed25519.VerifyWithOptions(k, digest[:], sig, &ed25519.Options{Hash: crypto.SHA512}); err != nil {
				return fmt.Errorf("Ed25519ph signature verification failed: %w", err)
			}
			return nil
		default:
			return fmt.Errorf("unsupported Ed25519 prehash algorithm %v", h)
		}
	case *rsa.PublicKey:
		digest, err := hashBytes(h, message)
		if err != nil {
			return err
		}
		if rsaPSS {
			if err := rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
				return fmt.Errorf("RSA-PSS signature verification failed: %w", err)
			}
			return nil
		}
		if err := rsa.VerifyPKCS1v15(k, h, digest, sig); err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

// rekorV2KeyAlgorithmDetails returns the Sigstore PublicKeyDetails protojson enum
// name, HashAlgorithm protojson enum name, and prehash function for Rekor v2
// hashedrekord v0.0.2 entry reconstruction.
func rekorV2KeyAlgorithmDetails(pub crypto.PublicKey) (keyDetails, protoHashAlg string, hashFunc crypto.Hash, err error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "", "", 0, errors.New("nil ECDSA public key")
		}
		switch k.Curve {
		case elliptic.P256():
			return "PKIX_ECDSA_P256_SHA_256", "SHA2_256", crypto.SHA256, nil
		case elliptic.P384():
			return "PKIX_ECDSA_P384_SHA_384", "SHA2_384", crypto.SHA384, nil
		case elliptic.P521():
			return "PKIX_ECDSA_P521_SHA_512", "SHA2_512", crypto.SHA512, nil
		default:
			return "", "", 0, fmt.Errorf("unsupported ECDSA curve %q", k.Curve.Params().Name)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", "", 0, fmt.Errorf("invalid Ed25519 public key length %d", len(k))
		}
		return "PKIX_ED25519_PH", "SHA2_512", crypto.SHA512, nil
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return "", "", 0, errors.New("nil RSA public key")
		}
		switch k.N.BitLen() {
		case 2048:
			return "PKIX_RSA_PKCS1V15_2048_SHA256", "SHA2_256", crypto.SHA256, nil
		case 3072:
			return "PKIX_RSA_PKCS1V15_3072_SHA256", "SHA2_256", crypto.SHA256, nil
		case 4096:
			return "PKIX_RSA_PKCS1V15_4096_SHA256", "SHA2_256", crypto.SHA256, nil
		default:
			return "", "", 0, fmt.Errorf("unsupported RSA modulus size %d for Rekor v2", k.N.BitLen())
		}
	default:
		return "", "", 0, fmt.Errorf("unsupported public key type %T", pub)
	}
}
