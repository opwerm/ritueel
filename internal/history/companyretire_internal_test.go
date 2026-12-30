package history

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"maps"
	"math/big"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// No ceremony of this version writes a CRL or a vouch file into a trust set of a company, so what the end of a root key
// does with them is judged here without a bundle.

var retireAt = time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC)

// retireSerial is a serial of 64 bits or more.
func retireSerial(n int64) *big.Int { return new(big.Int).Lsh(big.NewInt(n), 100) }

// retireRoot is a root certificate of the profile and its key.
func retireRoot(t *testing.T, label string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := pki.RootParams{Name: "Example Co", Label: label, Test: true, Serial: retireSerial(int64(label[0])), Key: &k.PublicKey, CeremonyTime: retireAt.AddDate(-1, 0, 0)}
	tbs, err := pki.RootTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pki.SignRoot(rand.Reader, k, p, tbs)
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.Assemble(tbs, sig, &k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, k
}

// retireCRL is a CRL of the root with the serials as entries, and the digest of its signature.
func retireCRL(t *testing.T, root *x509.Certificate, key *ecdsa.PrivateKey, number int64, at time.Time, serials ...int64) ([]byte, string) {
	t.Helper()
	p := pki.CRLParams{Root: root.Raw, Sequence: number, CeremonyTime: at}
	for _, n := range serials {
		p.Entries = append(p.Entries, pki.CRLEntry{Serial: retireSerial(n), RevokedAt: retireAt.AddDate(0, -6, 0), Reason: pki.CRLSuperseded, NotAfter: at.AddDate(1, 0, 0)})
	}
	tbs, err := pki.CRLTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pki.SignCRL(rand.Reader, key, p, tbs)
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.AssembleCRL(tbs, sig, root.Raw)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(sig)
	return pki.EncodeCRL(der), hex.EncodeToString(d[:])
}

func TestTheOtherFilesOfTheSetWhenARootKeyEnds(t *testing.T) {
	a, keyA := retireRoot(t, "A")
	b, keyB := retireRoot(t, "B")
	certs := map[string]*x509.Certificate{"A": a, "B": b}
	was := retireAt.AddDate(0, -6, 0)
	crlA, _ := retireCRL(t, a, keyA, 2, was)
	crlB, _ := retireCRL(t, b, keyB, 2, was, 7, 8)
	next, digest := retireCRL(t, b, keyB, 3, retireAt, 7, 8)
	short, shortDigest := retireCRL(t, b, keyB, 3, retireAt, 7)
	late, lateDigest := retireCRL(t, b, keyB, 3, retireAt.AddDate(0, 0, 1), 7, 8)
	number, numberDigest := retireCRL(t, b, keyB, 4, retireAt, 7, 8)
	stranger, strangerDigest := retireCRL(t, a, keyA, 3, retireAt, 7, 8)
	before := map[string][]byte{"crl-A.pem": crlA, "crl-B.pem": crlB, "vouches/x509-C-by-A.pem": []byte("1"), "vouches/openpgp-C-by-A.pgp": []byte("2"),
		"vouches/x509-C-by-B.pem": []byte("3"), "vouches/x509-D-by-B.pem": []byte("4"), "vouches/x509-A-by-B.pem": []byte("5")}
	after := map[string][]byte{"crl-B.pem": next, "vouches/x509-D-by-B.pem": []byte("4")}

	with := func(name string, data []byte) map[string][]byte {
		out := maps.Clone(after)
		if out[name] = data; data == nil {
			delete(out, name)
		}
		return out
	}
	for name, c := range map[string]struct {
		after  map[string][]byte
		digest string
		plan   func(p *files.CompanyRetirePlan)
		want   string
	}{
		"whole":                        {after, digest, nil, ""},
		"no CRL again":                 {with("crl-B.pem", nil), digest, nil, "the CRL of B is not in its trust set, and it was in the one before"},
		"the CRL before":               {with("crl-B.pem", crlB), digest, nil, "the CRL of B is not signed again"},
		"a revoked certificate less":   {with("crl-B.pem", short), shortDigest, nil, "the CRL of B does not hold every entry of the one before"},
		"another time":                 {with("crl-B.pem", late), lateDigest, nil, "the CRL of B is not signed again"},
		"another number":               {with("crl-B.pem", number), numberDigest, nil, "the CRL of B is not signed again"},
		"a CRL of another key":         {with("crl-B.pem", stranger), strangerDigest, nil, "the CRL of B is not signed again"},
		"another signature":            {after, shortDigest, nil, "the crl of B in its trust set is not the signature that its record names"},
		"another end in the plan":      {after, digest, func(p *files.CompanyRetirePlan) { p.CRLEnds = "2031-01-01T00:00:00Z" }, "the CRL of B is not signed again"},
		"a CRL which the plan has not": {after, digest, func(p *files.CompanyRetirePlan) { p.CRLs = nil }, "the CRLs of its plan are not those of its trust set"},
		"a CRL of the key that ended":  {with("crl-A.pem", crlA), digest, nil, "crl-A.pem"},
		"a vouch by the ended key":     {with("vouches/x509-C-by-A.pem", []byte("1")), digest, nil, "vouches/x509-C-by-A.pem"},
		"a vouch for the replacement":  {with("vouches/x509-C-by-B.pem", []byte("3")), digest, nil, "vouches/x509-C-by-B.pem"},
		"a vouch that is changed":      {with("vouches/x509-D-by-B.pem", []byte("x")), digest, nil, "vouches/x509-D-by-B.pem"},
		"a vouch that still counts":    {with("vouches/x509-D-by-B.pem", nil), digest, nil, "vouches/x509-D-by-B.pem"},
		"a vouch that was not there":   {with("vouches/x509-B-by-D.pem", []byte("9")), digest, nil, "vouches/x509-B-by-D.pem"},
		"a CRL of a key that is not":   {with("crl-Z.pem", next), digest, nil, "the trust set before its own has no CRL of Z"},
	} {
		n := &companyRetirement{label: "A", trustSequence: 3, plan: &files.CompanyRetirePlan{Label: "A", ReplacedBy: "C", CRLs: []string{"B"}, CRLEnds: "2030-03-29T10:00:00Z"},
			signatures: map[[2]string]string{{"B", files.KindCRL}: c.digest}}
		if c.plan != nil {
			c.plan(n.plan)
		}
		got := n.otherFilesDiffer(before, c.after, certs, retireAt)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The list after the end of a key is the one before without that key: it names no removal, and one key stays.
func TestTheRootListWhenARootKeyEnds(t *testing.T) {
	root := func(l string) rootlist.Root { return rootlist.Root{Label: l, X509SPKISHA256: strings.Repeat(l, 64)} }
	held := &rootlist.List{Roots: []rootlist.Root{root("A"), root("B"), root("C")}}
	for name, c := range map[string]struct {
		held *rootlist.List
		list rootlist.List
		want string
	}{
		"whole":                  {held, rootlist.List{Roots: []rootlist.Root{root("B"), root("C")}}, ""},
		"the key is still there": {held, rootlist.List{Roots: held.Roots}, "is not the root keys of the list before it without A"},
		"two keys end":           {held, rootlist.List{Roots: []rootlist.Root{root("B")}}, "is not the root keys of the list before it without A"},
		"another key is new":     {held, rootlist.List{Roots: []rootlist.Root{root("B"), root("C"), root("D")}}, "is not the root keys of the list before it without A"},
		"a removal": {held, rootlist.List{Roots: []rootlist.Root{root("B"), root("C")}, Removals: make([]rootlist.Removal, 1)},
			"names a removal, and a key that ends in good order is not a revoked key"},
		"the last key":   {&rootlist.List{Roots: held.Roots[:1]}, rootlist.List{}, "ends the last root key"},
		"no key of this": {&rootlist.List{Roots: held.Roots[1:]}, rootlist.List{Roots: held.Roots[1:]}, "is not a key of the list before it"},
	} {
		n := &companyRetirement{label: "A", trustSequence: 3, set: "3-00000000", ceremonyTime: "2028-02-29T10:00:00Z",
			plan: &files.CompanyRetirePlan{ListEnds: "2029-03-29T10:00:00Z"}}
		list := c.list
		list.Sequence, list.SignedAt, list.ExpiresAt = 3, retireAt, retireAt.AddDate(0, 13, 0)
		if got := n.rootsDiffer(c.held, &list); c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
