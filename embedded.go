package provenance

import (
	"errors"
	"fmt"
)

// HasEmbeddedRekor reports whether the object's signature carries an
// embedded Rekor TransparencyLogEntry in its CMS unsigned attributes —
// i.e. the signer used gitsign's offline Rekor mode
// (REQ-detect-embedded).
//
// It establishes NO trust and performs NO verification — it only
// inspects for the attribute's presence, so consumers can produce a
// precise unverifiable-versus-invalid diagnosis. An unsigned or
// structurally malformed object returns an error rather than answering
// false, so callers fail closed. The same applies to an object signed by a
// signature of another kind (ErrSignatureKind), which carries no
// sigstore attribute to inspect.
func HasEmbeddedRekor(obj Object) (bool, error) {
	if err := obj.validate(); err != nil {
		return false, err
	}
	_, sig, err := splitSignature(obj)
	if err != nil {
		return false, err
	}
	der, err := sigstoreSignature(sig)
	if err != nil {
		return false, err
	}
	si, err := parseCMS(der)
	if err != nil {
		return false, err
	}
	var raw []byte
	if err := unmarshalAttribute(si.UnsignedAttrs, oidRekorTransparencyLogEntry(), &raw); err != nil {
		if errors.Is(err, errAttrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("provenance: embedded Rekor attribute: %w", err)
	}
	return true, nil
}
