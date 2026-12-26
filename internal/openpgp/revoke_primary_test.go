package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// rkArmour writes bytes as one armour block, as a birth writes a revocation file.
func rkArmour(t testing.TB, blockType string, header map[string]string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, blockType, header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return append(buf.Bytes(), '\n')
}

// rkRevocation is the revocation packet that the primary of m makes for a reason.
func rkRevocation(t testing.TB, m madePerson, r openpgp.Reason) []byte {
	t.Helper()
	pkt, err := openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{Key: m.s, CreationTime: m.p.CreationTime, CeremonyTime: m.p.CeremonyTime}, r)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func rkRead(t testing.TB, pkt []byte) *openpgp.KeyRevocationFile {
	t.Helper()
	r, err := openpgp.ReadKeyRevocation(rkArmour(t, openpgp.RevocationArmourType, nil, pkt))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReadKeyRevocation(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	pkt := rkRevocation(t, w.tgt, openpgp.Compromised)
	file := rkArmour(t, openpgp.RevocationArmourType, nil, pkt)
	for _, f := range [][]byte{file, rkArmour(t, openpgp.RevocationArmourType, map[string]string{"Comment": "TEST ONLY"}, pkt)} {
		r, err := openpgp.ReadKeyRevocation(f)
		if err != nil {
			t.Fatal(err)
		}
		if r.Reason() != openpgp.Compromised || r.Issuer() != w.tgt.k.Primary.Fingerprint || !r.Created().Equal(w.tgt.p.CeremonyTime) || len(r.SHA256()) != 64 {
			t.Errorf("%v %s %s %s", r.Reason(), r.Issuer(), r.Created(), r.SHA256())
		}
		// Every verb writes the same words, of the value and of a pointer to it.
		words := "revocation of " + r.Issuer() + " (compromised)"
		if got, want := fmt.Sprintf("%v|%+v|%#v|%s|%x|%d", r, *r, r, r, *r, r), strings.Repeat(words+"|", 5)+words; got != want {
			t.Errorf("printed: %s", got)
		}
	}

	bound := rkRead(t, pkt) // the control of the refusals
	if bound.SHA256() == "" {
		t.Fatal("no digest")
	}
	subkey := slices.Clone(pkt)
	subkey[bytes.Index(subkey, []byte{4, 0x20, 19, 9})+1] = 0x28
	for name, c := range map[string]struct {
		file []byte
		says string
	}{
		"nothing":            {nil, "armour block"},
		"binary":             {pkt, "armour block"},
		"the earlier type":   {rkArmour(t, "PGP SIGNATURE", nil, pkt), "armour block"},
		"no final line feed": {file[:len(file)-1], "line feed"},
		"truncated":          {append(slices.Clone(file[:len(file)/2]), '\n'), "armour"},
		"bytes before":       {append([]byte("\n"), file...), "armour block"},
		"bytes after":        {append(slices.Clone(file), "x\n"...), "nothing else"},
		"two blocks":         {append(slices.Clone(file), file...), "second armour block"},
		"two packets":        {rkArmour(t, openpgp.RevocationArmourType, nil, append(slices.Clone(pkt), pkt...)), "after the first packet"},
		"trailing byte":      {rkArmour(t, openpgp.RevocationArmourType, nil, append(slices.Clone(pkt), 0)), "after the first packet"},
		"a short packet":     {rkArmour(t, openpgp.RevocationArmourType, nil, pkt[:len(pkt)-1]), "not a whole packet"},
		"too large":          {append(slices.Clone(file), bytes.Repeat([]byte("\n"), openpgp.MaxSignatureFileBytes)...), "longer than"},
		"a subkey revocation": {rkArmour(t, openpgp.RevocationArmourType, nil, subkey),
			"not a type 0x20 signature"},
		"a public key": {rkArmour(t, openpgp.RevocationArmourType, nil, w.tgt.cert), "public key"},
	} {
		r, err := openpgp.ReadKeyRevocation(c.file)
		if r != nil || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}

// A packet in a good block whose reason or creation time is not what a birth writes.
func TestReadKeyRevocationRefusesAReasonOrATimeThatABirthDoesNotWrite(t *testing.T) {
	t.Parallel()
	signer := newSigner(t)
	issuer := sub{Type: 33, Data: append([]byte{4}, make([]byte, 20)...)}
	at, reason := sub{Type: 2, Data: u32(1_700_000_000)}, sub{Type: 29, Data: []byte("\x02compromised")}
	for name, c := range map[string]struct {
		hashed []sub
		kind   error
		says   string
	}{
		"no reason":          {[]sub{at, issuer}, openpgp.ErrRevocationReason, "no reason"},
		"two reasons":        {[]sub{at, reason, reason, issuer}, openpgp.ErrRevocation, "more than one reason"},
		"the code 9":         {[]sub{at, {Type: 29, Data: []byte("\x09lost")}, issuer}, openpgp.ErrRevocationReason, "not one of the four"},
		"no creation time":   {[]sub{reason, issuer}, openpgp.ErrRevocation, "creation time"},
		"a time of 3 bytes":  {[]sub{{Type: 2, Data: []byte{1, 2, 3}}, reason, issuer}, openpgp.ErrRevocation, "creation time"},
		"the control, taken": {[]sub{at, reason, issuer}, nil, ""},
	} {
		pkt := sigSpec{Type: 0x20, Hashed: c.hashed, Key: signer.key}.build(t)
		r, err := openpgp.ReadKeyRevocation(rkArmour(t, openpgp.RevocationArmourType, nil, pkt))
		if c.kind == nil {
			if r == nil || err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if r != nil || !errors.Is(err, c.kind) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}

func TestAddedKeyRevocation(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certified, err := openpgp.MergeCertifications(w.tgt.cert, w.certify(t)...)
	if err != nil {
		t.Fatal(err)
	}
	at := len(wrap(tagPublicKey, splitPackets(t, certified)[0].Body))
	insert := func(pkts ...[]byte) []byte {
		return slices.Concat(certified[:at], slices.Concat(pkts...), certified[at:])
	}
	compromised, superseded := rkRevocation(t, w.tgt, openpgp.Compromised), rkRevocation(t, w.tgt, openpgp.Superseded)
	revoked := insert(compromised)
	r, err := openpgp.AddedKeyRevocation(certified, revoked)
	if err != nil || r.Reason() != openpgp.Compromised || r.SHA256() != rkRead(t, compromised).SHA256() {
		t.Fatalf("the good one: %v %v", r, err)
	}
	for held, cert := range map[bool][]byte{false: certified, true: revoked} {
		if got, err := openpgp.HoldsKeyRevocation(cert); err != nil || got != held {
			t.Errorf("holds a revocation: %v %v, want %v", got, err, held)
		}
	}
	changed := slices.Clone(revoked)
	changed[len(changed)-1] ^= 1
	forged := slices.Clone(compromised)
	forged[len(forged)-1] ^= 1
	for name, c := range map[string]struct {
		before, after []byte
		says          string
	}{
		"nothing added":                    {certified, certified, "more or less than one"},
		"taken away":                       {revoked, certified, "more or less than one"},
		"at the end":                       {certified, slices.Concat(certified, compromised), "more or less than one"},
		"another byte changed":             {certified, changed, "more or less than one"},
		"two revocations":                  {certified, insert(compromised, superseded), "not one signature packet"},
		"a second one":                     {revoked, insert(superseded, compromised), "already"},
		"of another key":                   {certified, insert(rkRevocation(t, w.iss, openpgp.Compromised)), "another key"},
		"a signature that does not verify": {certified, insert(forged), "does not verify"},
	} {
		got, err := openpgp.AddedKeyRevocation(c.before, c.after)
		if got != nil || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}

func TestMergeKeyRevocation(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	certified, err := openpgp.MergeCertifications(w.tgt.cert, w.certify(t)...)
	if err != nil {
		t.Fatal(err)
	}
	primary := len(wrap(tagPublicKey, splitPackets(t, certified)[0].Body))
	for _, reason := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
		pkt := rkRevocation(t, w.tgt, reason)
		for _, cert := range [][]byte{w.tgt.cert, certified} {
			before := slices.Clone(cert)
			out, err := openpgp.MergeKeyRevocation(cert, rkRead(t, pkt), reason)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, slices.Concat(cert[:primary], pkt, cert[primary:])) || !bytes.Equal(cert, before) {
				t.Error("the certificate is not the old one with the revocation after the primary")
			}
			if err := openpgp.CertExtends(cert, out); err != nil {
				t.Error(err)
			}
			own, others, err := openpgp.SplitCertifications(out)
			if err != nil {
				t.Fatal(err)
			}
			if _, had, _ := openpgp.SplitCertifications(cert); len(others) != len(had) {
				t.Errorf("%d certifications of others, %d before", len(others), len(had))
			}
			k, err := fkReadCertificate(own)
			if err != nil || !k.Primary.Revoked || len(k.KeySignatures) != 1 || k.KeySignatures[0].Reason != reason.Code {
				t.Fatalf("%v: %+v", err, k)
			}
		}
	}

	rev := rkRead(t, rkRevocation(t, w.tgt, openpgp.Superseded))
	out, err := openpgp.MergeKeyRevocation(certified, rev, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	forged := slices.Clone(rkRevocation(t, w.tgt, openpgp.Superseded))
	forged[len(forged)-1] ^= 1
	refused := func(what string, cert []byte, r *openpgp.KeyRevocationFile, reason openpgp.Reason, kind error, says string) {
		t.Helper()
		got, err := openpgp.MergeKeyRevocation(cert, r, reason)
		if got != nil || !errors.Is(err, kind) || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", what, err, says)
		}
	}
	refused("nil", certified, nil, openpgp.Superseded, openpgp.ErrParams, "no revocation")
	refused("zero", certified, &openpgp.KeyRevocationFile{}, openpgp.Superseded, openpgp.ErrParams, "no revocation")
	refused("another reason", certified, rev, openpgp.Compromised, openpgp.ErrRevocationReason, "is asked for")
	refused("an unknown reason", certified, rev, openpgp.Reason{Code: 9, Text: "lost"}, openpgp.ErrRevocationReason, "not one of the four")
	refused("twice", out, rev, openpgp.Superseded, openpgp.ErrMerge, "already")
	refused("another revocation stands", out, rkRead(t, rkRevocation(t, w.tgt, openpgp.Compromised)), openpgp.Compromised, openpgp.ErrMerge, "already")
	refused("the other key", certified, rkRead(t, rkRevocation(t, w.iss, openpgp.Superseded)), openpgp.Superseded, openpgp.ErrMerge, "another key")
	refused("a signature that does not verify", certified, rkRead(t, forged), openpgp.Superseded, openpgp.ErrRevocation, "does not verify")
	refused("no certificate", certified[1:], rev, openpgp.Superseded, openpgp.ErrCertification, "certificate")

	own, _, err := openpgp.SplitCertifications(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := openpgp.CheckRevokedForTest(own, openpgp.Superseded); err != nil {
		t.Error(err)
	}
	for what, err := range map[string]error{
		"another reason": openpgp.CheckRevokedForTest(own, openpgp.Compromised),
		"not revoked":    openpgp.CheckRevokedForTest(w.tgt.cert, openpgp.Superseded),
		"with others":    openpgp.CheckRevokedForTest(out[:len(out)-1], openpgp.Superseded),
	} {
		if !errors.Is(err, openpgp.ErrMerge) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestGpgShowsTheMergedKeyRevocation(t *testing.T) {
	t.Parallel()
	now := nowSec().Add(-time.Hour)
	w := certWorld{iss: makePerson(t, personParams(now)), tgt: makePerson(t, personParams(now)), at: now.Add(time.Minute)}
	certified, err := openpgp.MergeCertifications(w.tgt.cert, w.certify(t)...)
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
		out, err := openpgp.MergeKeyRevocation(certified, rkRead(t, rkRevocation(t, w.tgt, reason)), reason)
		if err != nil {
			t.Fatal(err)
		}
		// Into a home with no key, and into one that holds the certificate as it stood.
		for name, imports := range map[string][][]byte{"new": {out}, "over the old one": {certified, out}} {
			h := verifier.NewGPGHome(t)
			gpgMust(t, h, w.iss.cert, "--import")
			for _, c := range imports {
				gpgMust(t, h, c, "--import")
			}
			listing, _ := gpgMust(t, h, nil, "--with-colons", "--check-sigs", w.tgt.k.Primary.Fingerprint)
			if s := string(listing); !strings.Contains(s, "pub:r:") || !strings.Contains(s, "rev:!:") ||
				!strings.Contains(s, "sig:!::19:"+keyIDOf(w.iss.k.Primary.Fingerprint)) {
				t.Errorf("%s, %s:\n%s", reason.Text, name, s)
			}
		}
	}
}
