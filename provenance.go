package provenance

// Error is a constant sentinel error returned by provenance verification.
type Error string

func (e Error) Error() string { return string(e) }
