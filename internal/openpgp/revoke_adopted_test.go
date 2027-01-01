package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// The end of a main key that somebody brought along: the revocation that the adoption stored goes into the certificate, for each
// kind of key that an adoption takes.

// raAdopted is an adopted key with the two revocations that an adoption stores, dated at the adoption.
type raAdopted struct {
	cert    []byte
	issuer  *openpgp.AdoptedIssuer
	fp      string
	revoked map[string][]byte // the packet, by the word of the reason
}

func raMake(t *testing.T, b *fkBase, at time.Time) raAdopted {
	t.Helper()
	ak := adMake(t, b)
	cert, _ := adAdopt(t, ak, false, at)
	k, err := fkReadCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	a, err := openpgp.NewAdoptedIssuer(k, fkStdSigner(t, b))
	if err != nil {
		t.Fatal(err)
	}
	out := raAdopted{cert: cert, issuer: a, fp: k.Primary.Fingerprint, revoked: map[string][]byte{}}
	for _, r := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
		plan, err := openpgp.PlanKeyRevocation(ak.k, at, r)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, plan)
		if err != nil {
			t.Fatal(err)
		}
		out.revoked[r.Text] = rev.Signature()
	}
	return out
}

func raRead(t *testing.T, pkt []byte) *openpgp.KeyRevocationFile {
	t.Helper()
	r, err := openpgp.ReadStoredKeyRevocation(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMergeKeyRevocationOfAnAdoptedKey(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		a, other := raMake(t, b, adTime), raMake(t, b, adTime.Add(time.Hour))
		at := len(fkJoin(fkSplit(t, a.cert)[0]))
		for _, reason := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
			pkt := a.revoked[reason.Text]
			r := raRead(t, pkt)
			if r.Reason() != reason || r.Issuer() != a.fp || !r.Created().Equal(adTime) {
				t.Errorf("read: %v %s %s", r, r.Issuer(), r.Created())
			}
			out, err := openpgp.MergeKeyRevocation(a.cert, r, reason)
			if err != nil {
				t.Fatalf("%s: %v", reason.Text, err)
			}
			if !bytes.Equal(out, slices.Concat(a.cert[:at], pkt, a.cert[at:])) {
				t.Error("the certificate is not the old one with the revocation after the primary")
			}
			k, err := fkReadCertificate(out)
			if err != nil || !k.Primary.Revoked {
				t.Errorf("the revoked certificate: %v", err)
			}
			if added, err := openpgp.AddedKeyRevocation(a.cert, out); err != nil || added.SHA256() != r.SHA256() {
				t.Errorf("the revocation that was added: %v %v", added, err)
			}
			for what, c := range map[string]struct {
				pkt  []byte
				says string
			}{
				"a changed value":       {raFlip(pkt, len(pkt)-1), "does not verify"},
				"a changed hash tag":    {raFlip(pkt, raTagAt(t, pkt)), "hash tag"},
				"another creation time": {raFlip(pkt, bytes.Index(pkt, u32(uint32(adTime.Unix())))+3), "hash tag"},
			} {
				got, err := openpgp.MergeKeyRevocation(a.cert, raRead(t, c.pkt), reason)
				if got != nil || !errors.Is(err, openpgp.ErrRevocation) || !strings.Contains(err.Error(), c.says) {
					t.Errorf("%s: %v, want %q", what, err, c.says)
				}
			}
		}
		// another adoption of the same key makes its own revocation, and it reads for this certificate too: root.json tells them apart
		if x, y := raRead(t, a.revoked["compromised"]), raRead(t, other.revoked["compromised"]); x.SHA256() == y.SHA256() {
			t.Error("two adoptions gave one digest")
		}
	})
}

// raFlip is the packet with one bit of one byte changed.
func raFlip(pkt []byte, at int) []byte {
	out := bytes.Clone(pkt)
	out[at] ^= 1
	return out
}

// raTagAt is where the two bytes of the hash tag of a signature packet begin.
func raTagAt(t *testing.T, pkt []byte) int {
	t.Helper()
	body := fkSplit(t, pkt)[0].Body
	hashed := int(body[4])<<8 | int(body[5])
	unhashed := int(body[6+hashed])<<8 | int(body[7+hashed])
	return len(pkt) - len(body) + 8 + hashed + unhashed
}

// A revocation of a key of another kind does not verify, whatever it names.
func TestReadRevocationHoldsTheKindOfThePrimary(t *testing.T) {
	made := map[string]raAdopted{}
	for _, b := range fkBases(t) {
		made[b.name] = raMake(t, b, adTime)
	}
	for name, a := range made {
		k, err := fkReadCertificate(a.cert)
		if err != nil {
			t.Fatal(err)
		}
		primary, err := openpgp.AdoptedPrimaryKey(k)
		if err != nil {
			t.Fatal(err)
		}
		for from, o := range made {
			rev, err := openpgp.ReadRevocation(o.revoked["compromised"], primary)
			if from == name {
				if err != nil || rev.Issuer != a.fp || rev.Reason != openpgp.Compromised {
					t.Errorf("%s: %v %v", name, rev, err)
				}
				continue
			}
			if rev != nil || !errors.Is(err, openpgp.ErrRevocation) {
				t.Errorf("a revocation of %s for the primary of %s: %v %v", from, name, rev, err)
			}
		}
	}
}

// The bound of an RSA revocation is its own, and one byte more is refused before anything is read.
func TestTheBoundOfAnRSARevocation(t *testing.T) {
	for size, says := range map[int]string{640: "shortest", 641: "longer than 640 bytes"} {
		body := bytes.Repeat([]byte{4}, size)
		body[2] = 1 // RSA
		if _, err := openpgp.RevocationIssuer(wrapLong(tagSignature, body)); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%d bytes: %v, want %q", size, err, says)
		}
	}
}

func TestReadStoredKeyRevocationRefuses(t *testing.T) {
	a := raMake(t, fkNamed(t, "ed25519"), adTime)
	pkt := a.revoked["superseded"]
	for what, in := range map[string][]byte{
		"nothing": nil, "a certificate": a.cert, "a byte after": append(bytes.Clone(pkt), 0), "a cut packet": pkt[:len(pkt)-1],
	} {
		if r, err := openpgp.ReadStoredKeyRevocation(in); r != nil || !errors.Is(err, openpgp.ErrRevocation) {
			t.Errorf("%s: %v %v", what, r, err)
		}
	}
	mine := bytes.Clone(pkt)
	r := raRead(t, mine)
	want := r.SHA256()
	clear(mine)
	if r.SHA256() != want {
		t.Error("the packet that was read is the caller's own")
	}
}

// GnuPG shows the key as revoked for each kind of key, and a signature that the key made before as one by a revoked key. sqv
// refuses it.
func TestGpgAndSqvReadTheEndOfAnAdoptedKey(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		t.Parallel()
		now := nowSec()
		a := raMake(t, b, now.Add(-3*time.Hour))
		message := []byte("signed before the end\n")
		sig, err := openpgp.DetachedSignatureFor(rand.Reader, a.issuer, now.Add(-2*time.Hour), message)
		if err != nil {
			t.Fatal(err)
		}
		if !sqvAccepts(t, a.cert, sig, message, a.fp, now) {
			t.Fatal("sqv refuses the signature before the end")
		}
		for _, reason := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
			out, err := openpgp.MergeKeyRevocation(a.cert, raRead(t, a.revoked[reason.Text]), reason)
			if err != nil {
				t.Fatal(err)
			}
			// into a home with no key, and into one that holds the certificate as it stood
			for name, imports := range map[string][][]byte{"new": {out}, "over the old one": {a.cert, out}} {
				h := verifier.NewGPGHome(t)
				for _, c := range imports {
					gpgMust(t, h, c, "--import")
				}
				listing, _ := gpgMust(t, h, nil, "--with-colons", "--check-sigs", a.fp)
				if s := string(listing); !strings.Contains(s, "pub:r:") || !strings.Contains(s, "rev:!:") {
					t.Errorf("%s, %s:\n%s", reason.Text, name, s)
				}
			}
			if sqvAccepts(t, out, sig, message, a.fp, now) {
				t.Errorf("%s: sqv accepts a signature of the ended key", reason.Text)
			}
		}
	})
}
