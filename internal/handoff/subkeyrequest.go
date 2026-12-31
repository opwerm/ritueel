package handoff

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// This file is the requester's side for one type of request: it makes the two files of an openpgp-subkey
// request whose key is on an OpenPGP card, in the cloud key service or in software. It opens no card and writes no file.

// ErrNotMade is wrapped by every error of [MakeSubkeyRequest] and [CardEvidence]: the request was not made. The
// error of package openpgp is wrapped too, and with it the error of a signer that failed.
var ErrNotMade = errors.New("handoff: the request was not made")

// notMade makes an error with fixed words.
func notMade(words string) error { return fmt.Errorf("%w: %s", ErrNotMade, words) }

// maxEvidenceCertificate is the most bytes of one certificate that the certifier takes as evidence of a card
// (docs/reference/hand-off-contract.md, "Evidence for a PIV key"; attest.MaxCertificateSize).
const maxEvidenceCertificate = 16 << 10

// CardAttestation is the evidence that an OpenPGP card gives for a key that it made: two certificates, each in
// DER.
type CardAttestation struct {
	// Key is the certificate that the card made for the key.
	Key []byte
	// Card is the card's own attestation certificate, which signed the first.
	Card []byte
}

// SubkeyRequest says what a request of type openpgp-subkey is made of.
type SubkeyRequest struct {
	// Stem is the name of the request ([ValidStem]).
	Stem string
	// Subkey is the public key with its creation time ([openpgp.NewSubkey]).
	Subkey *openpgp.Subkey
	// Capability is sign or authenticate.
	Capability string
	// Primaries are the active primaries in the order of the root list, or the one adopted primary of a personal
	// bundle: 1 to [MaxPrimaries], none twice.
	Primaries []*openpgp.PrimaryKey
	// SignedAt is the time that the back-signatures carry, in whole seconds, not before the creation of the subkey
	// or of a primary. No clock is read here, so the caller gives the present time: a time in the certifier's
	// future is not refused before the signatures are made, and the certifier refuses the request.
	SignedAt time.Time
	// Store is where the key lives: [StoreOpenPGPCard], [StoreKMS] or [StoreSoftware]. The store piv holds no subkey.
	Store Store
	// KeyARN is the name of a key in the cloud key service: required for the store aws-kms and refused for any other.
	KeyARN string
	// Attestation is the evidence of the card. It is required for the store openpgp-card and refused for software,
	// so a key with evidence is not written down as a software key. That a signer without evidence is a card is not
	// seen here: a caller that has a card says StoreOpenPGPCard.
	Attestation *CardAttestation
}

// proofFile is a proof file of type openpgp-subkey as it is written, with its members in the order of the
// test vectors.
type proofFile struct {
	Handoff       int             `json:"handoff"`
	Type          Type            `json:"type"`
	RequestSHA256 string          `json:"request_sha256"`
	Store         Store           `json:"store"`
	Primaries     []string        `json:"primaries"`
	Capabilities  []string        `json:"capabilities"`
	Evidence      json.RawMessage `json:"evidence,omitempty"`
}

// CardEvidence is the member evidence of a proof of the store openpgp-card: the two certificates in Base64, the
// certificate of the key first. sub is the subkey that the evidence is for, and the certificate of the key must
// hold its public key.
//
// It does not judge the evidence: whether the chain leads to a pinned root of the maker is check 7, made by the
// verifier of the store. A caller that wants that answer before the card signs gives the verifier a [Proof] with
// these bytes.
func CardEvidence(a CardAttestation, sub *openpgp.Subkey) (json.RawMessage, error) {
	want := sub.PublicKey()
	if want == nil {
		return nil, notMade("there is no subkey")
	}
	if len(a.Key) > maxEvidenceCertificate || len(a.Card) > maxEvidenceCertificate {
		return nil, notMade("a certificate is larger than 16 KiB")
	}
	leaf, err := x509.ParseCertificate(a.Key)
	if err != nil {
		return nil, notMade("the certificate of the key does not parse as one DER certificate")
	}
	if _, err := x509.ParseCertificate(a.Card); err != nil {
		return nil, notMade("the certificate of the card does not parse as one DER certificate")
	}
	if got, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !want.Equal(got) {
		return nil, notMade("the card attests another key than the subkey")
	}
	out, err := json.Marshal(wireAttestation{Attestation: []string{
		base64.StdEncoding.EncodeToString(a.Key), base64.StdEncoding.EncodeToString(a.Card),
	}})
	if err != nil {
		return nil, fmt.Errorf("%w: writing the evidence: %w", ErrNotMade, err)
	}
	return out, nil
}

// cloudEvidence is the member evidence of a proof of the store aws-kms: the ARN of the key and its public key. It proves nothing: the certifier reads the
// key from the service itself.
func cloudEvidence(arn string, sub *openpgp.Subkey) (json.RawMessage, error) {
	key := sub.PublicKey()
	switch {
	case key == nil:
		return nil, notMade("there is no subkey")
	case arn == "":
		return nil, notMade("the store aws-kms needs the ARN of the key")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, notMade("the public key of the subkey cannot be written")
	}
	out, err := json.Marshal(struct {
		KeyARN    string `json:"key_arn"`
		PublicKey string `json:"public_key"`
	}{arn, base64.StdEncoding.EncodeToString(der)})
	if err != nil {
		return nil, fmt.Errorf("%w: writing the evidence: %w", ErrNotMade, err)
	}
	return out, nil
}

// MakeSubkeyRequest makes the files of a request of type openpgp-subkey: [FileSubkey], with the subkey and one
// back-signature by the signer for each primary, and [FileProof]. They are the files that [LoadRequest] reads
// from requests/<stem>/ and [Checker.Check] judges.
//
// Everything that can be refused without the signer is refused before it is asked, because a card may want a
// touch for each signature. Each signature is verified before it is used ([openpgp.BackSign]), and the proof is
// read again with [ReadProof]. That the evidence is good is not decided here (see [CardEvidence]). Nothing is
// returned with an error, and every error wraps [ErrNotMade].
func MakeSubkeyRequest(s openpgp.DigestSigner, r SubkeyRequest) (*Request, error) {
	if !ValidStem(r.Stem) {
		return nil, notMade("the stem is not 1 to 63 lower-case letters, digits and hyphens that start with a letter or a digit")
	}
	if r.Capability != "sign" && r.Capability != "authenticate" {
		return nil, notMade("the capability is not sign or authenticate")
	}
	if len(r.Primaries) > MaxPrimaries {
		return nil, notMade(fmt.Sprintf("there are more than %d primaries", MaxPrimaries))
	}
	primaries := slices.Clone(r.Primaries)
	proof := proofFile{Handoff: Version, Type: TypeOpenPGP, Store: r.Store, Capabilities: []string{r.Capability}}
	switch r.Store {
	case StoreOpenPGPCard:
		if r.Attestation == nil {
			return nil, notMade("the store openpgp-card needs the attestation of the card")
		}
		evidence, err := CardEvidence(*r.Attestation, r.Subkey)
		if err != nil {
			return nil, err
		}
		proof.Evidence = evidence
	case StoreSoftware:
		if r.Attestation != nil {
			return nil, notMade("a software key has no attestation")
		}
	case StoreKMS:
		if r.Attestation != nil {
			return nil, notMade("a key in the cloud key service has no attestation of a card")
		}
		evidence, err := cloudEvidence(r.KeyARN, r.Subkey)
		if err != nil {
			return nil, err
		}
		proof.Evidence = evidence
	default:
		return nil, notMade("the store is not openpgp-card, aws-kms or software")
	}
	if r.Store != StoreKMS && r.KeyARN != "" {
		return nil, notMade("the ARN of a key is only for a key in the cloud key service")
	}

	// The names are taken before the signer runs, so that they are of the keys that BackSign is given.
	for _, p := range primaries {
		if p != nil { // BackSign refuses it
			proof.Primaries = append(proof.Primaries, p.Fingerprint())
		}
	}
	sigs, err := openpgp.BackSign(s, r.Subkey, primaries, r.SignedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotMade, err)
	}
	file := append(r.Subkey.Packet(), bytes.Join(sigs, nil)...)
	sum := sha256.Sum256(file)
	proof.RequestSHA256 = hex.EncodeToString(sum[:])
	text, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: writing the proof file: %w", ErrNotMade, err)
	}
	text = append(text, '\n')
	if _, err := ReadProof(text); err != nil {
		return nil, fmt.Errorf("%w: the proof file does not read back: %w", ErrNotMade, err)
	}
	return &Request{Stem: r.Stem, Files: map[string][]byte{FileProof: text, FileSubkey: file}}, nil
}
