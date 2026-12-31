package ceremony

import (
	"time"

	"ritueel.id/ritueel/internal/pki"
)

// companyCRLEnd is the next update of the CRL file of the root key of the label, whose certificate is root. It is the
// zero time for a key that has no CRL: a key on a root card that has certified nothing signs none (record 0006, rule 55).
func companyCRLEnd(file, root []byte, label string) (time.Time, error) {
	if file == nil {
		return time.Time{}, nil
	}
	crl, err := pki.ReadCRL(file, root)
	if err != nil {
		return time.Time{}, ownErr(err, "the CRL of %s in the newest trust set cannot be read", label)
	}
	return crl.NextUpdate, nil
}
