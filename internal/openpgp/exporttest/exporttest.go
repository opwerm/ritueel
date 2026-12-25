// Package exporttest makes, at test time, the file of an exported secret OpenPGP key, as another OpenPGP program
// writes it, for the tests of the packages that read such a file (the adoption of a person's own key, record 0008,
// rule 5). The keys are made in memory with go-crypto, a program that is not the reader under test; none is a
// constant of the tests and none is written to a file.
//
// # Test support only
//
// The package is Go source that is not a _test.go file, so that the tests of several packages can import it, and
// only tests import it: it takes a testing.TB, it fails the test on any error, it panics at its start in a program
// that is not a test binary, and a test of the package scans the imports of the non-test files of the module. It
// starts no program, opens no file, reads no clock, and asks no card.
//
// A key of each kind is made once for the test binary, because an RSA key of 4096 bits is slow to make: [Make]
// takes the material of the key from that one copy, and writes the user IDs, the subkeys and the signatures that
// the [Spec] asks for.
package exporttest

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
)

// Epoch is the creation time of every key of this package and, unless [Spec.SignedAt] says otherwise, of every
// signature on it: 2023-11-14T22:13:20Z.
var Epoch = time.Unix(1700000000, 0).UTC()

// Algorithm is the kind of the primary key.
type Algorithm int

// The kinds of primary key that [Make] makes.
const (
	// P384 is ECDSA on P-384.
	P384 Algorithm = iota + 1
	// RSA4096 is RSA with a 4096-bit modulus.
	RSA4096
	// Ed25519 is EdDSA legacy on Ed25519.
	Ed25519
)

// ExportMark is the subpacket "exportable certification" of a self-signature.
type ExportMark int

// The marks.
const (
	// NoMark writes no such subpacket.
	NoMark ExportMark = iota
	// ExportableYes writes it with the value 1.
	ExportableYes
	// ExportableNo writes it with the value 0.
	ExportableNo
)

// Identity is a user ID to put on the key: the text is "Name <Email>".
type Identity struct {
	// Name may hold any character that go-crypto accepts, a letter outside ASCII and a line break among
	// them; Email is a bare address.
	Name, Email string
	// Comment, when it is not empty, stands after the name in round brackets, as gpg writes a comment.
	Comment string
	// Weak signs the user ID with SHA-1, so that the key is bound to it by a weak hash only.
	Weak bool
	// EndsAfter, when it is not zero, is the end of the key that this user ID's signature says, counted from the
	// creation of the key, in the place of [Spec.EndsAfter].
	EndsAfter time.Duration
	// Primary writes the primary mark in the signature of this user ID, whether it is the first or not.
	Primary bool
	// Mark writes the subpacket "exportable certification" (type 4) in the self-signature of the user ID, with the
	// value 1 or 0. It is made for ECDSA keys only, and the signature that it writes has the key flags certify and
	// sign, the primary mark when this is the first user ID or Primary is set, and no end or preference, whatever
	// the other options say. go-crypto, which the reader asks for a second opinion, refuses a signature with the
	// value 0, so the reader does not count it.
	Mark ExportMark
	// Uncounted adds a second self-signature of the user ID that the reader cannot count (it holds the exportable
	// mark with the value 0), dated UncountedOffset after the others (before them when it is negative), and
	// leaves the signature that go-crypto wrote. It is made for ECDSA keys only.
	Uncounted       bool
	UncountedOffset time.Duration
	// Revoke adds a revocation of the user ID by the primary (reason: no longer valid), dated RevokeOffset after the
	// signatures of the user ID, which the reader counts. It is made for ECDSA keys only.
	Revoke       bool
	RevokeOffset time.Duration
	// SignedOffset is added to [Spec.SignedAt] for the signatures of this user ID.
	SignedOffset time.Duration
	// Encrypt adds the key flag for encrypting communications to the self-signature, so that the flags of
	// this user ID differ from those of one without it.
	Encrypt bool
}

// Text is the user ID as it stands in the packet: "Name <Email>", or the name alone when there is no address. A
// comment stands after the name in round brackets.
func (i Identity) Text() string {
	name := i.Name
	if i.Comment != "" {
		name += " (" + i.Comment + ")"
	}
	if i.Email == "" {
		return name
	}
	return name + " <" + i.Email + ">"
}

// Subkeys say which subkeys the key has.
type Subkeys int

// The subkeys of a key.
const (
	// NoSubkey leaves the key with its primary and its user IDs.
	NoSubkey Subkeys = iota
	// Encryption adds one encryption subkey.
	Encryption
	// EncryptionAndSigning adds an encryption subkey and a signing subkey with its back-signature.
	EncryptionAndSigning
)

// Spec is what the file holds.
type Spec struct {
	// Algorithm is the primary key; the zero value is P384. Variant tells two keys of one algorithm apart: the
	// same Algorithm and Variant are the same key, whatever the user IDs.
	Algorithm Algorithm
	Variant   int
	// Identities are the user IDs, the first with the primary mark in its signature. There is at least one.
	Identities []Identity
	// Subkeys are the subkeys.
	Subkeys Subkeys
	// SignedAt is the creation time of every signature; the zero value is [Epoch].
	SignedAt time.Time
	// EndsAfter is the end of the key counted from its creation, which every self-signature says; zero says
	// that the key has no end.
	EndsAfter time.Duration
	// Passphrase protects the secret of the key; empty leaves it unprotected.
	Passphrase string
	// DirectKey adds a direct-key signature that counts, dated SignedAt; DirectUncounted adds one that the reader
	// cannot count, dated DirectUncountedOffset after SignedAt (before it when negative). ECDSA keys only.
	DirectKey             bool
	DirectUncounted       bool
	DirectUncountedOffset time.Duration
	// Revoked adds a key revocation by the primary, with the reason "no reason".
	Revoked bool
	// PublicOnly writes the public key and no secret: the file of a program that exports the public key.
	PublicOnly bool
}

// Key is a made key: its exported file and what a test needs to know about it.
type Key struct {
	// File is the exported secret key, binary.
	File []byte
	// Fingerprint is the version 4 fingerprint of the primary, 40 lower-case hexadecimal digits.
	Fingerprint string
	// Created is the creation time of the primary.
	Created time.Time
	// UserIDs are the texts of the user IDs, in the order of the Spec.
	UserIDs []string
	// SubkeyFingerprints are the fingerprints of the subkeys, in the order of the file.
	SubkeyFingerprints []string
}

// Armour writes a binary key file as one armour block of a private key, as a program that exports with an option
// for text writes it.
func Armour(t testing.TB, file []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, "PGP PRIVATE KEY BLOCK", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(file); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// base is the material of one key: the file of a key with an encryption subkey and a signing subkey.
type base struct {
	file []byte
	err  error
	once sync.Once
}

// kind names one key of the test binary: an algorithm and a variant, so that a test can have two keys of one
// algorithm that are not the same key.
type kind struct {
	algo    Algorithm
	variant int
}

var (
	basesMu sync.Mutex
	bases   = map[kind]*base{}
)

// baseOf is the base of a kind, made when it is first asked for.
func baseOf(k kind) *base {
	basesMu.Lock()
	defer basesMu.Unlock()
	b := bases[k]
	if b == nil {
		b = &base{}
		bases[k] = b
	}
	return b
}

func config(algo Algorithm, at time.Time, hash crypto.Hash, life time.Duration) *packet.Config {
	// go-crypto adds a random notation to a signature by default, which it refuses with some hashes.
	noNotation := false
	c := &packet.Config{
		NonDeterministicSignaturesViaNotation: &noNotation,
		DefaultHash:                           hash,
		DefaultCipher:                         packet.CipherAES256,
		Time:                                  func() time.Time { return at },
		S2KConfig:                             &s2k.Config{S2KMode: s2k.IteratedSaltedS2K, S2KCount: 65536, Hash: crypto.SHA256},
		KeyLifetimeSecs:                       uint32(life / time.Second),
	}
	switch algo {
	case RSA4096:
		c.Algorithm, c.RSABits = packet.PubKeyAlgoRSA, 4096
	case Ed25519:
		c.Algorithm, c.Curve = packet.PubKeyAlgoEdDSA, packet.Curve25519
	default:
		c.Algorithm, c.Curve = packet.PubKeyAlgoECDSA, packet.CurveNistP384
	}
	return c
}

// material makes, once for the test binary, the file of a key of the algorithm and the variant with its two
// subkeys.
func material(t testing.TB, algo Algorithm, variant int) []byte {
	t.Helper()
	if algo != P384 && algo != RSA4096 && algo != Ed25519 {
		t.Fatalf("exporttest: no such algorithm %d", algo)
	}
	b := baseOf(kind{algo, variant})
	b.once.Do(func() {
		cfg := config(algo, Epoch, crypto.SHA256, 0)
		e, err := pgp.NewEntity("Base Person", "", "base@example.org", cfg)
		if err != nil {
			b.err = err
			return
		}
		if err := e.AddSigningSubkey(cfg); err != nil {
			b.err = err
			return
		}
		var buf bytes.Buffer
		b.err = e.SerializePrivateWithoutSigning(&buf, cfg)
		b.file = buf.Bytes()
	})
	if b.err != nil {
		t.Fatalf("exporttest: make the key material: %v", b.err)
	}
	return b.file
}

// Make writes the file of the key that the Spec describes. It fails the test on any fault.
func Make(t testing.TB, s Spec) *Key {
	t.Helper()
	if s.Algorithm == 0 {
		s.Algorithm = P384
	}
	if len(s.Identities) == 0 {
		t.Fatal("exporttest: a key needs a user ID")
	}
	at := s.SignedAt
	if at.IsZero() {
		at = Epoch
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(material(t, s.Algorithm, s.Variant)))
	if err != nil || len(ents) != 1 {
		t.Fatalf("exporttest: read the key material: %v", err)
	}
	e := ents[0]
	e.Identities = map[string]*pgp.Identity{}
	switch s.Subkeys {
	case NoSubkey:
		e.Subkeys = nil
	case Encryption:
		e.Subkeys = e.Subkeys[:1]
	}
	k := &Key{Fingerprint: hex.EncodeToString(e.PrimaryKey.Fingerprint), Created: e.PrimaryKey.CreationTime.UTC()}
	for _, sk := range e.Subkeys {
		k.SubkeyFingerprints = append(k.SubkeyFingerprints, hex.EncodeToString(sk.PublicKey.Fingerprint))
	}
	p := patches{replace: map[string][]byte{}, after: map[string][][]byte{}}
	for _, id := range s.Identities {
		idAt := at.Add(id.SignedOffset)
		life := s.EndsAfter
		if id.EndsAfter != 0 {
			life = id.EndsAfter
		}
		cfg := config(s.Algorithm, idAt, crypto.SHA256, life)
		if err := e.AddUserId(id.Name, id.Comment, id.Email, cfg); err != nil {
			t.Fatalf("exporttest: add a user ID: %v", err)
		}
		ident := e.Identities[id.Text()]
		if ident == nil {
			t.Fatalf("exporttest: the user ID was not added as it was given")
		}
		if id.Encrypt || id.Weak || id.Primary {
			// go-crypto does not take SHA-1 as the hash of a new key, so a weak signature is made by signing
			// the same one again with the hash set by hand.
			sig := ident.SelfSignature
			sig.FlagEncryptCommunications = sig.FlagEncryptCommunications || id.Encrypt
			if id.Primary {
				yes := true
				sig.IsPrimaryId = &yes
			}
			if id.Weak {
				sig.Hash = crypto.SHA1
				cfg.DefaultHash = crypto.SHA1
			}
			if err := sig.SignUserId(ident.UserId.Id, e.PrimaryKey, e.PrivateKey, cfg); err != nil {
				t.Fatalf("exporttest: sign a user ID again: %v", err)
			}
		}
		if id.Mark != NoMark {
			p.replace[id.Text()] = localSignature(t, e, id.Text(), idAt, id.Primary || len(k.UserIDs) == 0, id.Mark)
		}
		if id.Revoke {
			p.after[id.Text()] = append(p.after[id.Text()], builtSignature(t, e, 0x30, id.Text(), idAt.Add(id.RevokeOffset), false, NoMark))
		}
		if id.Uncounted {
			p.after[id.Text()] = append(p.after[id.Text()], builtSignature(t, e, 0x13, id.Text(), idAt.Add(id.UncountedOffset), false, ExportableNo))
		}
		k.UserIDs = append(k.UserIDs, id.Text())
	}
	cfg := config(s.Algorithm, at, crypto.SHA256, s.EndsAfter)
	if s.DirectKey {
		p.direct = append(p.direct, builtSignature(t, e, 0x1F, "", at, false, NoMark))
	}
	if s.DirectUncounted {
		p.direct = append(p.direct, builtSignature(t, e, 0x1F, "", at.Add(s.DirectUncountedOffset), false, ExportableNo))
	}
	if s.Revoked {
		if err := e.RevokeKey(packet.NoReason, "", cfg); err != nil {
			t.Fatalf("exporttest: revoke the key: %v", err)
		}
	}
	if s.Passphrase != "" {
		if err := e.PrivateKey.EncryptWithConfig([]byte(s.Passphrase), cfg); err != nil {
			t.Fatalf("exporttest: protect the secret: %v", err)
		}
		for i := range e.Subkeys {
			if err := e.Subkeys[i].PrivateKey.EncryptWithConfig([]byte(s.Passphrase), cfg); err != nil {
				t.Fatalf("exporttest: protect the secret of a subkey: %v", err)
			}
		}
	}
	var buf bytes.Buffer
	write := func() error { return e.SerializePrivateWithoutSigning(&buf, cfg) }
	if s.PublicOnly {
		write = func() error { return e.Serialize(&buf) }
	}
	if err := write(); err != nil {
		t.Fatalf("exporttest: write the file: %v", err)
	}
	k.File = buf.Bytes()
	if len(p.replace) > 0 || len(p.after) > 0 || len(p.direct) > 0 {
		k.File = patched(t, k.File, p)
	}
	return k
}

// String is the key as a line of a failure: its algorithm is not told, and no secret is in it.
func (k *Key) String() string { return fmt.Sprintf("exporttest key %s", k.Fingerprint) }
