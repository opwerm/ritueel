//go:build linux || darwin

package ceremony

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/answer"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootlist"
)

func imNew(t *testing.T, label string) (*crKit, *requesttest.Request) {
	t.Helper()
	k, r := crNew(t, label, true), requesttest.New(t, "mesh", "mesh.example.org")
	k.in.Intermediate = &CompanyIntermediateIn{Stem: r.Stem, Request: r.CSR, Serial: new(big.Int).Lsh(big.NewInt(7), 100)}
	return k, r
}

func imKinds(list []CompanySignature) string {
	var out []string
	for _, s := range list {
		out = append(out, s.Kind)
	}
	return strings.Join(out, " ")
}

func TestARootSignsAnIntermediateItsCRLAndItsOwnRenewal(t *testing.T) {
	k, r := imNew(t, "A")
	made := k.make(t)
	if got := imKinds(k.done); got != "primary-self-signature root-certificate intermediate-certificate crl root-list" {
		t.Fatal(got)
	}
	if len(made.Files) != 5 || len(made.Answer) != 2 || made.Answer[0].Path != "requests/mesh/mesh.cert.pem" || made.Answer[1].Path != "requests/mesh/mesh.result.json" {
		t.Fatalf("%d files, %d of the answer", len(made.Files), len(made.Answer))
	}
	issued, crl, bundle := made.Answer[0].Data, cmFile(t, made.Files, "crl-A.pem"), cmFile(t, made.Files, "ca-bundle.pem")

	// the present judge of the service that asked, from its own files
	held, err := rootlist.ParseHeld(cmFile(t, made.Files, "root-list.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := answer.Config{Held: held, CABundle: bundle, Now: func() time.Time { return k.in.Time.AddDate(0, 1, 0) }}
	cfg.Validity.MinMonths, cfg.Validity.MaxMonths = 12, 14
	c, err := answer.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	asked, err := answer.AskedFromRequest(&handoff.Request{Stem: "mesh", Files: map[string][]byte{handoff.FileCSR: r.CSR, handoff.FileProof: r.Proof}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.Check(asked, &answer.Answer{Stem: "mesh", Files: map[string][]byte{answer.FileCert: issued, answer.FileResult: made.Answer[1].Data}})
	if err != nil || !v.Accepted() {
		t.Fatalf("%v %+v", err, v)
	}

	// OpenSSL: a leaf inside the names has a path, and one outside has none
	at := k.in.Time.AddDate(0, 1, 0)
	if err := r.OpenSSLTakesLeaf(t, "a.mesh.example.org", issued, bundle, crl, at); err != nil {
		t.Error(err)
	}
	if err := r.OpenSSLTakesLeaf(t, "a.other.example.org", issued, bundle, crl, at); err == nil || !strings.Contains(err.Error(), "permitted subtree") {
		t.Errorf("a leaf outside the names: %v", err)
	}

	// The next renewal by the other card copies the CRL, and the one after by this card signs it again, also after the root ended.
	k.next(t, made, 300*24*time.Hour)
	k.in.Intermediate, k.in.PreviousCRLs = nil, map[string][]byte{"A": crl}
	other := *k
	other.in.Label, other.in.Signer = "B", k.birth.in.Signer
	if made := other.make(t); len(made.Files) != 5 || !bytes.Equal(cmFile(t, made.Files, "crl-A.pem"), crl) || len(made.Answer) != 0 {
		t.Error("the CRL of the other key was not copied")
	}
	k.done = nil
	k.in.Time = k.in.Time.AddDate(4, 0, 0)
	if made := k.make(t); imKinds(k.done) != "primary-self-signature root-certificate crl root-list" || bytes.Equal(cmFile(t, made.Files, "crl-A.pem"), crl) {
		t.Errorf("%s", imKinds(k.done))
	}
}

func TestARootSignsNoIntermediateThatItMayNot(t *testing.T) {
	for name, c := range map[string]struct {
		change func(k *crKit, r *requesttest.Request)
		want   string
	}{
		"no request":             {func(k *crKit, _ *requesttest.Request) { k.in.Intermediate.Request = nil }, "the request of the intermediate cannot be read"},
		"a changed request":      {func(k *crKit, r *requesttest.Request) { k.in.Intermediate.Request = append(slices.Clone(r.CSR), 'x') }, "cannot be read"},
		"no serial":              {func(k *crKit, _ *requesttest.Request) { k.in.Intermediate.Serial = nil }, "cannot be made"},
		"the serial of the root": {func(k *crKit, _ *requesttest.Request) { k.in.Intermediate.Serial = k.in.Serial }, "one serial"},
		"a name that is none":    {func(k *crKit, _ *requesttest.Request) { k.in.Intermediate.Stem = "../x" }, "is not one"},
		"a CRL of nobody":        {func(k *crKit, _ *requesttest.Request) { k.in.PreviousCRLs = map[string][]byte{"C": []byte("x")} }, "no such key"},
		"a CRL that is none":     {func(k *crKit, _ *requesttest.Request) { k.in.PreviousCRLs = map[string][]byte{"B": []byte("x")} }, "cannot be read"},
		"the key of the other root": {func(k *crKit, _ *requesttest.Request) {
			root := k.birth.keys[CompanyKey{"B", port.PurposeX509Root}].(*ecdsa.PrivateKey)
			k.in.Intermediate.Request = requesttest.Of(t, "mesh", root, "mesh.example.org").CSR
		}, "cannot be made"},
	} {
		t.Run(name, func(t *testing.T) {
			k, r := imNew(t, "A")
			c.change(k, r)
			made, err := RenewCompany(context.Background(), k.in)
			if made != nil || err == nil || !strings.Contains(err.Error(), c.want) || len(k.done) != 0 {
				t.Errorf("%v, %d signatures", err, len(k.done))
			}
		})
	}
}

// The judge finds each file of the answer or the CRL that is not of this ceremony.
func TestTheJudgeOfAnIntermediate(t *testing.T) {
	k, _ := imNew(t, "A")
	made := k.make(t)
	other, _ := imNew(t, "A")
	theirs := other.make(t)
	at := func(m *CompanyMade, name string) int {
		return slices.IndexFunc(m.Files, func(f CompanyFile) bool { return strings.HasSuffix(f.Path, name) })
	}
	for name, change := range map[string]func(m *CompanyMade){
		"no answer":                  func(m *CompanyMade) { m.Answer = nil },
		"half an answer":             func(m *CompanyMade) { m.Answer = m.Answer[:1] },
		"another certificate":        func(m *CompanyMade) { m.Answer[0].Data = theirs.Answer[0].Data },
		"another answer, both files": func(m *CompanyMade) { m.Answer = theirs.Answer },
		"another result":             func(m *CompanyMade) { m.Answer[1].Data = theirs.Answer[1].Data },
		"no CRL":                     func(m *CompanyMade) { m.Files = slices.Delete(m.Files, at(m, "crl-A.pem"), at(m, "crl-A.pem")+1) },
		"the CRL of another root":    func(m *CompanyMade) { m.Files[at(m, "crl-A.pem")].Data = theirs.Files[at(theirs, "crl-A.pem")].Data },
		"a CRL that is none":         func(m *CompanyMade) { m.Files[at(m, "crl-A.pem")].Data = []byte("x") },
	} {
		m := &CompanyMade{SetDir: made.SetDir, Files: slices.Clone(made.Files), Answer: slices.Clone(made.Answer)}
		change(m)
		if err := judgeCompanyRenewal(k.in, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := judgeCompanyRenewal(k.in, made); err != nil {
		t.Error(err)
	}
}
