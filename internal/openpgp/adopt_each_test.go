package openpgp_test

import (
	"crypto/rand"
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// A ceremony that counts its signatures is told of each one before the next is made, and its error is the last thing that happens.
func TestAnExtensionTellsOfEachSignatureBeforeTheNext(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		spec, _ := adqRichSpec()
		k := fkRead(t, adqFile(t, b, spec))
		cs := &adqCountingSigner{Signer: fkStdSigner(t, b)}
		a, err := openpgp.NewAdoptedIssuer(k, cs)
		if err != nil {
			t.Fatal(err)
		}
		p := adqBase(adqA, adqB, adqC)
		p.TemplateUserID = ""
		plan, err := openpgp.PlanAdoption(k, p)
		if err != nil || len(plan.Signatures) < 2 {
			t.Fatalf("the plan: %v", err)
		}
		var subjects, want []string
		for _, s := range plan.Signatures {
			want = append(want, s.Subject)
		}
		ext, err := openpgp.ExtendAdoptedEach(rand.Reader, a, p, func(s openpgp.PlannedSignature, _ openpgp.Addition) error {
			subjects = append(subjects, s.Subject)
			if cs.n != len(subjects) {
				t.Errorf("the signer made %d signatures, and %d were told of", cs.n, len(subjects))
			}
			return nil
		})
		if err != nil || len(ext.Additions()) != len(want) || !slices.Equal(subjects, want) {
			t.Fatalf("told of %q, want %q: %v", subjects, want, err)
		}
		cs.n = 0
		stop := errors.New("test: the journal cannot be written")
		if ext, err := openpgp.ExtendAdoptedEach(rand.Reader, a, p, func(openpgp.PlannedSignature, openpgp.Addition) error { return stop }); !errors.Is(err, stop) || ext != nil || cs.n != 1 {
			t.Errorf("after an error of the first: %v, an extension %v, %d signatures", err, ext != nil, cs.n)
		}
	})
}
