package files

// The record of a revoked company key while two or more keys stay, as during the overlap after a root key was added. Each
// key that stays signs the next root list (record 0007, rule 12), so the record has no one root: it leaves root out, and
// each signature names its key by the label (signers.go). One key that stays has the form with root only.

// severalStay reports whether the record of a revoked company key is of the form for two or more keys that stay.
func (r *Record) severalStay() bool { return r.Root == nil && len(r.Signatures) > 1 }
