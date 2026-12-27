package openpgp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// renewWorld is the published key of a person as a birth leaves it: certified by another key, with a subkey that signs, one that authenticates and one
// that encrypts. A card signs for all of it, played by a signer that holds its key privately.
type renewWorld struct {
	b, by           madePerson
	signK, authK    *ecdsa.PrivateKey
	sign, auth, enc string // the fingerprints of the subkeys
	full            []byte // with the certification by the other key
	certs           []*openpgp.Certification
	bound           time.Time // the time of the first bindings
}

// renewAt is the time of the n-th yearly renewal.
func renewAt(n int) time.Time { return ceremony.AddDate(n, 0, 0) }

func newRenewWorld(t testing.TB) renewWorld {
	t.Helper()
	w := renewWorld{b: makePerson(t, personParams(ceremony)), by: makePerson(t, personParams(ceremony)), bound: ceremony.Add(time.Hour)}
	var bindings []*openpgp.AdoptedBinding
	for _, capability := range []string{"sign", "authenticate"} {
		k := genKey(t)
		at := ceremony
		binding, err := openpgp.BindAdoptedSubkey(rand.Reader, w.b.a, openpgp.AdoptedBindParams{
			CeremonyTime: w.bound, Subkey: wrap(tagSubkey, keyBody(&k.PublicKey, at)),
			BackSig: backSig(t, k, at, &w.b.s.key.PublicKey, w.b.p.CreationTime, nil), Capability: capability,
		})
		if err != nil {
			t.Fatalf("BindAdoptedSubkey: %v", err)
		}
		if capability == "sign" {
			w.signK, w.sign = k, binding.Fingerprint()
		} else {
			w.authK, w.auth = k, binding.Fingerprint()
		}
		bindings = append(bindings, binding)
	}
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, ceremony)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, w.b.a, sub, w.bound)
	if err != nil {
		t.Fatal(err)
	}
	w.enc = sub.Fingerprint()
	own := abMerge(t, w.b.cert, append(bindings, binding)...)
	k, err := fkReadCertificate(own)
	if err != nil {
		t.Fatal(err)
	}
	w.certs = certify(t, w.by.k, w.by.a, k, openpgp.CertificationParams{CeremonyTime: w.bound, UserIDs: []string{personHome, personWork}})
	if w.full, err = openpgp.MergeCertifications(own, w.certs...); err != nil {
		t.Fatal(err)
	}
	return w
}

// renewOwn reads the certificate without the certifications of others, with the issuer of it.
func (w renewWorld) renewOwn(t testing.TB, full []byte) (*openpgp.ForeignKey, *openpgp.AdoptedIssuer) {
	t.Helper()
	own, _, err := openpgp.SplitCertifications(full)
	if err != nil {
		t.Fatal(err)
	}
	k, err := fkReadCertificate(own)
	if err != nil {
		t.Fatal(err)
	}
	a, err := openpgp.NewAdoptedIssuer(k, w.b.s)
	if err != nil {
		t.Fatal(err)
	}
	return k, a
}

// renewAll renews the three subkeys of full at the time at to the end ends, and the primary to primaryEnds when that is not zero.
func (w renewWorld) renewAll(t testing.TB, full []byte, at, ends, primaryEnds time.Time) []byte {
	t.Helper()
	k, a := w.renewOwn(t, full)
	var ext *openpgp.Extension
	if !primaryEnds.IsZero() {
		p, err := openpgp.RenewalExtension(k, at, primaryEnds)
		if err != nil {
			t.Fatalf("RenewalExtension: %v", err)
		}
		if ext, err = openpgp.ExtendAdopted(rand.Reader, a, p); err != nil {
			t.Fatalf("ExtendAdopted: %v", err)
		}
	}
	var bs []*openpgp.RenewedBinding
	for _, fp := range []string{w.sign, w.auth, w.enc} {
		b, err := openpgp.RenewBinding(rand.Reader, a, k, openpgp.RenewBindingParams{CeremonyTime: at, Subkey: fp, Ends: ends, Extension: ext})
		if err != nil {
			t.Fatalf("RenewBinding: %v", err)
		}
		bs = append(bs, b)
	}
	out, err := openpgp.MergeRenewal(full, ext, bs...)
	if err != nil {
		t.Fatalf("MergeRenewal: %v", err)
	}
	return out
}

// renewChecked holds a renewed certificate to the continuity rule, to the layout of the certifications of others and to what our reader reads.
func (w renewWorld) renewChecked(t testing.TB, before, after []byte, at, ends, primaryEnds time.Time) {
	t.Helper()
	if err := openpgp.CertExtends(before, after); err != nil {
		t.Errorf("CertExtends: %v", err)
	}
	own, others, err := openpgp.SplitCertifications(after)
	if err != nil {
		t.Fatal(err)
	}
	if len(others) != len(w.certs) {
		t.Errorf("%d certifications of others, not %d", len(others), len(w.certs))
	}
	if again, err := openpgp.MergeCertifications(own, w.certs...); err != nil || !bytes.Equal(again, after) {
		t.Errorf("the certifications are not where MergeCertifications puts them: %v", err)
	}
	k, err := fkReadCertificate(own)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, s := range k.Subkeys {
		if s.Fingerprint == w.sign || s.Fingerprint == w.auth || s.Fingerprint == w.enc {
			found++
			flags := map[string]uint8{w.sign: 0x02, w.auth: 0x20, w.enc: 0x0C}[s.Fingerprint]
			if !s.Bound || s.Revoked || s.Flags != flags || !s.BoundAt.Equal(at) || !s.Expires.Equal(ends) {
				t.Errorf("subkey with flags %#x: bound %v, at %v, ends %v, flags %#x", flags, s.Bound, s.BoundAt, s.Expires, s.Flags)
			}
		}
	}
	if found != 3 {
		t.Errorf("%d subkeys, not 3", found)
	}
	// the end of the primary, as the next renewal sees it: an end that is not later is refused
	if _, err := openpgp.RenewalExtension(k, at.Add(time.Hour), primaryEnds); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("the end of the primary is not %v: %v", primaryEnds, err)
	}
	if _, err := openpgp.RenewalExtension(k, at.Add(time.Hour), primaryEnds.Add(time.Second)); err != nil {
		t.Errorf("an end after %v is refused: %v", primaryEnds, err)
	}
}

func TestThreeYearlyRenewalsOfAPublishedKey(t *testing.T) {
	t.Parallel()
	w := newRenewWorld(t)
	before := w.full
	primaryEnds := w.b.p.ExpiresAt
	for n := 1; n <= 3; n++ {
		at, ends := renewAt(n), renewAt(n).AddDate(0, 13, 0)
		var extend time.Time
		if ends.After(primaryEnds) {
			extend = at.AddDate(3, 0, 0)
			primaryEnds = extend
		}
		calls := w.b.s.calls
		after := w.renewAll(t, before, at, ends, extend)
		want := 3
		if !extend.IsZero() {
			want += len(personIDs())
		}
		if got := w.b.s.calls - calls; got != want {
			t.Errorf("renewal %d asked the signer %d times, not %d", n, got, want)
		}
		w.renewChecked(t, before, after, at, ends, primaryEnds)
		before = after
	}
	if !primaryEnds.After(w.b.p.ExpiresAt) {
		t.Error("no renewal of the three extended the primary")
	}
}

func TestARenewalIsRefused(t *testing.T) {
	t.Parallel()
	w := newRenewWorld(t)
	k, a := w.renewOwn(t, w.full)
	at, ends := renewAt(1), renewAt(1).AddDate(0, 13, 0)
	good := openpgp.RenewBindingParams{CeremonyTime: at, Subkey: w.sign, Ends: ends}
	firstEnd := w.bound.AddDate(0, 13, 0)

	// a key whose sign subkey is revoked
	plan, err := openpgp.PlanSubkeyRevocation(k, w.bound.Add(time.Hour), w.sign, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, plan)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := openpgp.MergeSubkeyRevocations(w.full, rev)
	if err != nil {
		t.Fatal(err)
	}
	rk, ra := w.renewOwn(t, revoked)

	for name, c := range map[string]struct {
		a    *openpgp.AdoptedIssuer
		k    *openpgp.ForeignKey
		p    func(*openpgp.RenewBindingParams)
		kind error
		text string
	}{
		"revoked":                {ra, rk, nil, openpgp.ErrRequest, "revoked"},
		"not in the certificate": {a, k, func(p *openpgp.RenewBindingParams) { p.Subkey = strings.Repeat("ab", 20) }, openpgp.ErrRequest, "no such subkey"},
		"the same end":           {a, k, func(p *openpgp.RenewBindingParams) { p.Ends = firstEnd }, openpgp.ErrParams, "not after the end that the subkey has"},
		"after the primary":      {a, k, func(p *openpgp.RenewBindingParams) { p.Ends = w.b.p.ExpiresAt.Add(time.Second) }, openpgp.ErrParams, "after the end of the primary"},
		"the clock of the last binding": {a, k, func(p *openpgp.RenewBindingParams) { p.CeremonyTime = w.bound },
			openpgp.ErrParams, "not after the newest signature"},
		"another certificate": {a, w.b.k, nil, openpgp.ErrParams, "not the certificate"},
	} {
		p := good
		if c.p != nil {
			c.p(&p)
		}
		calls := w.b.s.calls
		got, err := openpgp.RenewBinding(rand.Reader, c.a, c.k, p)
		if got != nil || !errors.Is(err, c.kind) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %v", name, err)
		}
		if w.b.s.calls != calls {
			t.Errorf("%s: the signer was asked", name)
		}
	}

	bind := func(p openpgp.RenewBindingParams) *openpgp.RenewedBinding {
		t.Helper()
		b, err := openpgp.RenewBinding(rand.Reader, a, k, p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b, again := bind(good), bind(good)

	// a soft revocation that a newer binding outranks: our reader takes the subkey as live, and a renewal does not bind it again
	rebound := bytes.Replace(revoked, rev.Signature(), slices.Concat(rev.Signature(), b.Signature()), 1)
	ok, oa := w.renewOwn(t, rebound)
	later := good
	later.CeremonyTime, later.Ends = at.Add(time.Hour), ends.Add(time.Hour)
	if got, err := openpgp.RenewBinding(rand.Reader, oa, ok, later); got != nil || !errors.Is(err, openpgp.ErrRequest) || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("rebound after a revocation: %v", err)
	}

	// a binding that only the extension of the same ceremony allows is not merged without it
	ep, err := openpgp.RenewalExtension(k, at, at.AddDate(3, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	ext, err := openpgp.ExtendAdopted(rand.Reader, a, ep)
	if err != nil {
		t.Fatal(err)
	}
	longer := good
	longer.Ends, longer.Extension = w.b.p.ExpiresAt.AddDate(0, 1, 0), ext
	long := bind(longer)
	for name, c := range map[string]struct {
		cert []byte
		bs   []*openpgp.RenewedBinding
		kind error
	}{
		"nothing":               {w.full, nil, openpgp.ErrParams},
		"empty":                 {w.full, []*openpgp.RenewedBinding{{}}, openpgp.ErrParams},
		"twice":                 {w.full, []*openpgp.RenewedBinding{b, again}, openpgp.ErrMerge},
		"revoked":               {revoked, []*openpgp.RenewedBinding{b}, openpgp.ErrMerge},
		"another primary":       {w.by.cert, []*openpgp.RenewedBinding{b}, openpgp.ErrMerge},
		"the same one merged":   {mustMergeRenewal(t, w.full, b), []*openpgp.RenewedBinding{b}, openpgp.ErrMerge},
		"without the extension": {w.full, []*openpgp.RenewedBinding{long}, openpgp.ErrMerge},
	} {
		if got, err := openpgp.MergeRenewal(c.cert, nil, c.bs...); got != nil || !errors.Is(err, c.kind) {
			t.Errorf("merge, %s: %v", name, err)
		}
	}

	for name, end := range map[string]time.Time{"the same end": w.b.p.ExpiresAt, "an earlier end": w.b.p.ExpiresAt.Add(-time.Hour)} {
		if _, err := openpgp.RenewalExtension(k, at, end); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("extension, %s: %v", name, err)
		}
	}
}

func mustMergeRenewal(t testing.TB, cert []byte, bs ...*openpgp.RenewedBinding) []byte {
	t.Helper()
	out, err := openpgp.MergeRenewal(cert, nil, bs...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestACertificationIsRenewedWithWhatMakesAFirstOne(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	ids := []string{personHome, personWork}
	first := certify(t, w.iss.k, w.iss.a, w.tgt.k, openpgp.CertificationParams{CeremonyTime: w.at, UserIDs: ids})
	old, err := openpgp.MergeCertifications(w.tgt.cert, first...)
	if err != nil {
		t.Fatal(err)
	}
	at := w.at.AddDate(1, 0, 0)
	second := certify(t, w.iss.k, w.iss.a, w.tgt.k, openpgp.CertificationParams{CeremonyTime: at, UserIDs: ids})
	renewed, err := openpgp.MergeCertifications(old, second...)
	if err != nil {
		t.Fatal(err)
	}
	if err := openpgp.CertExtends(old, renewed); err != nil {
		t.Error(err)
	}
	all := slices.Concat(first, second)
	if again, err := openpgp.MergeCertifications(w.tgt.cert, first[0], second[0], first[1], second[1]); err != nil || !bytes.Equal(again, renewed) {
		t.Errorf("a set made at once is another one: %v", err)
	}
	file, err := openpgp.CertificationFile(all...)
	if err != nil {
		t.Fatal(err)
	}
	read, err := openpgp.ReadStoredCertificationFile(file, w.iss.k, w.tgt.k)
	if err != nil || len(read) != 4 {
		t.Fatalf("%d certifications: %v", len(read), err)
	}
	live := 0
	for _, c := range read {
		if c.ValidAt(w.at.AddDate(0, 18, 0)) {
			live++
		}
	}
	if live != 2 {
		t.Errorf("%d certifications are live after the first ones ended, not 2", live)
	}
}

func TestTheCertificateOfACompanyPrimaryIsExtended(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	uid, err := openpgp.UserID("Example Test", "A", "release@example.org", true)
	if err != nil {
		t.Fatal(err)
	}
	p := openpgp.PrimaryParams{Key: s, CreationTime: ceremony, CeremonyTime: ceremony, ExpiresAt: ceremony.AddDate(3, 0, 0), UserID: uid}
	cert, err := openpgp.NewPrimary(rand.Reader, p)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := openpgp.Fingerprint(&s.key.PublicKey, ceremony)
	if err != nil {
		t.Fatal(err)
	}
	before := cert
	for n := 1; n <= 3; n++ {
		p.CeremonyTime, p.ExpiresAt = renewAt(n), renewAt(n+3)
		after, err := openpgp.ExtendCertificate(rand.Reader, p, before)
		if err != nil {
			t.Fatalf("renewal %d: %v", n, err)
		}
		if err := openpgp.CertExtends(before, after); err != nil {
			t.Error(err)
		}
		if keys, err := openpgp.ReadKeyring(after, []openpgp.KeyringEntry{{Label: "A", Fingerprint: fp}}); err != nil || len(keys) != 1 {
			t.Fatalf("renewal %d: ReadKeyring: %v", n, err)
		}
		before = after
	}
	for name, c := range map[string]struct {
		change func(*openpgp.PrimaryParams)
		text   string
	}{
		"the same end":  {func(q *openpgp.PrimaryParams) { q.CeremonyTime = renewAt(4) }, "new end is not after"},
		"an old clock":  {func(q *openpgp.PrimaryParams) { q.ExpiresAt = renewAt(9) }, "not after the newest certification"},
		"another time":  {func(q *openpgp.PrimaryParams) { q.CreationTime = ceremony.Add(-time.Second) }, "not of this key"},
		"another label": {func(q *openpgp.PrimaryParams) { q.UserID = strings.Replace(uid, " A ", " B ", 1) }, "not of this key"},
	} {
		q := p
		c.change(&q)
		calls := s.calls
		if got, err := openpgp.ExtendCertificate(rand.Reader, q, before); got != nil || !errors.Is(err, openpgp.ErrParams) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %v", name, err)
		}
		if s.calls != calls {
			t.Errorf("%s: the signer was asked", name)
		}
	}
}

// dataSignature is a signature of the message by a subkey at the time at.
func dataSignature(t testing.TB, k *ecdsa.PrivateKey, created, at time.Time) []byte {
	t.Helper()
	fp := fingerprint(&k.PublicKey, created)
	return sigSpec{
		Type:     0x00,
		Hashed:   []sub{{Type: 2, Data: u32(uint32(at.Unix()))}, {Type: 33, Data: append([]byte{4}, fp...)}},
		Unhashed: []sub{{Type: 16, Data: fp[12:]}},
		Data:     [][]byte{message},
		Key:      k,
	}.build(t)
}

// GnuPG and sqv read the certificate before and after the old end of the subkeys, with the clock set. sqv judges signing subkeys alone.
func TestGpgAndSqvReadARenewedCertificate(t *testing.T) {
	t.Parallel()
	w := newRenewWorld(t)
	oldEnd := w.bound.AddDate(0, 13, 0)
	ends := renewAt(1).AddDate(0, 13, 0)
	renewed := w.renewAll(t, w.full, renewAt(1), ends, time.Time{})
	before, after := oldEnd.AddDate(0, 0, -7), oldEnd.AddDate(0, 0, 7)
	primary := w.b.k.Primary.Fingerprint

	t.Run("sqv", func(t *testing.T) {
		for name, c := range map[string]struct {
			cert  []byte
			at    time.Time
			valid bool
		}{
			"old, before the old end":     {w.full, before, true},
			"old, after the old end":      {w.full, after, false},
			"renewed, before the old end": {renewed, before, true},
			"renewed, after the old end":  {renewed, after, true},
			"renewed, after the new end":  {renewed, ends.AddDate(0, 0, 7), false},
		} {
			err := verifier.SQVVerify(t, c.cert, dataSignature(t, w.signK, ceremony, c.at), message, primary, c.at)
			if (err == nil) != c.valid {
				t.Errorf("%s: %v", name, err)
			}
		}
	})

	t.Run("gpg", func(t *testing.T) {
		for name, c := range map[string]struct {
			cert     []byte
			at       time.Time
			validity string // "-" is valid, "e" is expired
		}{
			"old, after the old end":      {w.full, after, "e"},
			"renewed, before the old end": {renewed, before, "-"},
			"renewed, after the old end":  {renewed, after, "-"},
			"renewed, after the new end":  {renewed, ends.AddDate(0, 0, 7), "e"},
		} {
			h := verifier.NewGPGHome(t)
			run := func(args ...string) string {
				out, status, err := h.Run(nil, append([]string{"--no-autostart", "--faked-system-time", strconv.FormatInt(c.at.Unix(), 10) + "!"}, args...)...)
				if err != nil {
					t.Fatalf("%s: gpg %v: %v: %q", name, args, err, status)
				}
				return string(out)
			}
			if _, status, err := h.Run(c.cert, "--no-autostart", "--import"); err != nil {
				t.Fatalf("%s: import: %v: %q", name, err, status)
			}
			var got []string
			for _, line := range strings.Split(run("--with-colons", "--list-keys"), "\n") {
				if f := strings.Split(line, ":"); f[0] == "sub" {
					got = append(got, f[1]+f[11])
				}
			}
			slices.Sort(got)
			v := c.validity
			if want := []string{v + "a", v + "e", v + "s"}; !slices.Equal(got, want) {
				t.Errorf("%s: the subkeys are %v, not %v", name, got, want)
			}
		}
	})
}

// Whatever stands in the stored certificate, a merge of a renewal gives an error or a certificate that extends it.
func FuzzMergeRenewal(f *testing.F) {
	w := newRenewWorld(f)
	k, a := w.renewOwn(f, w.full)
	b, err := openpgp.RenewBinding(rand.Reader, a, k, openpgp.RenewBindingParams{CeremonyTime: renewAt(1), Subkey: w.sign, Ends: renewAt(1).AddDate(0, 13, 0)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(w.full)
	f.Add(k.Certificate())
	f.Add(w.b.cert)
	f.Add(w.full[:len(w.full)-3])
	f.Fuzz(func(t *testing.T, cert []byte) {
		out, err := openpgp.MergeRenewal(cert, nil, b)
		if err != nil {
			if out != nil {
				t.Error("a certificate with an error")
			}
			return
		}
		if err := openpgp.CertExtends(cert, out); err != nil {
			t.Error(err)
		}
	})
}
