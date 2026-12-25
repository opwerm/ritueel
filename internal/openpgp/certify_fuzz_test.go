package openpgp_test

import (
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// No file of certifications panics the reader, and what it accepts is what the writer writes.
func FuzzReadCertificationFile(f *testing.F) {
	w := newCertWorld(f)
	certs := w.certify(f)
	file, err := openpgp.CertificationFile(certs...)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(file)
	f.Add(file[:len(file)-1])
	f.Add(slices.Concat(file, file))
	f.Add(certs[0].Signature())
	f.Add(w.tgt.cert)
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := openpgp.ReadCertificationFile(b, w.iss.k, w.tgt.k)
		if err != nil {
			if got != nil || !errors.Is(err, openpgp.ErrCertification) {
				t.Fatalf("a refusal that is not an ErrCertification alone: %v", err)
			}
			return
		}
		again, err := openpgp.CertificationFile(got...)
		if err != nil || !slices.Equal(again, b) {
			t.Fatalf("what is accepted is not what is written: %v", err)
		}
		if _, err := openpgp.ReadCertification(b, w.iss.k, w.tgt.k, personHome); err == nil {
			t.Fatal("a file is read as one signature")
		}
	})
}
