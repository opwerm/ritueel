package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the artifacts of the ceremony that ends an old root key of a company in good order (record 0007,
// rules 5, 8, 11 and 12; record 0019, rules 13 to 15): the next root list without that key, which every active key signs,
// the ending one included. It makes no removal authorisation and uses none: a retired key is not a thief's key. The
// certificates and the primaries of the keys that stay are copied byte for byte, so no key extends itself here. It opens
// no card, asks no person and writes no file. company_retire_check.go judges the bytes before they are given out. No
// command calls it yet: apply does not offer to end a root key.

// PlanCompanyRetireSignatures lists every signature of the ceremony that ends the key retired, in the order that they are
// made. active are all active root keys, the one that ends included, and crls those of them that have a CRL. In label
// order each key that stays signs its CRL again, when it has one, and then the root list, so each card is used in one
// stretch. No host takes the list before the last signature.
func PlanCompanyRetireSignatures(active, crls []string, retired string, sequence int64) []CompanySignature {
	var out []CompanySignature
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	add := func(l, kind, file string) {
		out = append(out, CompanySignature{N: len(out) + 1, Label: l, Purpose: port.PurposeX509Root, Kind: kind, File: set + file})
	}
	for _, l := range slices.Sorted(slices.Values(active)) {
		if l != retired && slices.Contains(crls, l) {
			add(l, files.KindCRL, companyCRLName(l))
		}
		add(l, kindRootList, trustset.RootListJWSFile)
	}
	return out
}

// CompanyRetireIn is what [RetireCompanyKey] needs.
type CompanyRetireIn struct {
	// Name and Address are the name and the release address of ritueel.yaml, and Test its test mark. They must be the
	// ones that the certificates and the user IDs of the previous set carry.
	Name, Address string
	Test          bool
	// Time is the ceremony time, in whole seconds.
	Time time.Time
	// Sequence is the trust sequence of the new set, and LastRecordSHA256 the end of the history.
	Sequence         int64
	LastRecordSHA256 string
	// Previous are all files of the newest trust set, by their name in it.
	Previous map[string][]byte
	// Earlier and DeadNumbers are the history of the root lists, as trustset.Input takes them.
	Earlier     []history.RootList
	DeadNumbers []int64
	// Label is the key that ends.
	Label string
	// ReplacedBy is the key that took its place, and OverlapUntil the day that the person named at that key. Both are
	// empty for a set that gets smaller.
	ReplacedBy   string
	OverlapUntil time.Time
	// RetireOn and Reason are the day that the person moved the end to, with the reason: see keyend.Question.
	RetireOn time.Time
	Reason   string
	// Declared are the delegations of the wanted files and Answers the certificates that completed ceremonies gave.
	// NeedsRead is true when the caller read all of both.
	Declared  []CompanyDeclared
	Answers   []CompanyAnswer
	NeedsRead bool
	// Signer, Before and After are as in [CompanyMakeIn]. Signer is asked for the X.509 key of every active label.
	Signer func(ctx context.Context, key CompanyKey) (crypto.Signer, error)
	Before func(CompanySignature) error
	After  func(s CompanySignature, signatureSHA256 string) error
}

// companyRetirer is one run of [RetireCompanyKey].
type companyRetirer struct {
	companyMaker
	retire CompanyRetireIn
	set    *companySet
	labels []string
	crls   map[string][]byte
}

// RetireCompanyKey makes the signatures of [PlanCompanyRetireSignatures], each once and in order, and the next trust set.
// It refuses with a [*CompanyRetireRefused] before a key is asked when something holds the key ([JudgeCompanyRetire]).
// The result is judged, and returned only when the judge accepts it. Any error gives no result, and nothing is tried
// again: the key that was to end is then as active as before.
func RetireCompanyKey(ctx context.Context, in CompanyRetireIn) (made *CompanyMade, err error) {
	m := &companyRetirer{retire: in, crls: map[string][]byte{}, companyMaker: companyMaker{
		in:      CompanyMakeIn{Signer: in.Signer, Before: in.Before, After: in.After},
		signers: map[CompanyKey]*gateSigner{}, public: map[CompanyKey]*ecdsa.PublicKey{}, certs: map[string][]byte{},
	}}
	err = guardMake("card or key", func() error {
		if err := m.check(); err != nil {
			return err
		}
		set, err := m.sign(ctx)
		if err != nil {
			return err
		}
		made, err = m.result(set)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("the root key was not ended: %w", err)
	}
	return made, nil
}

// check refuses everything that can be seen before a key is asked.
func (m *companyRetirer) check() (err error) {
	in := m.retire
	if in.Signer == nil || in.Time.IsZero() || in.Time.Nanosecond() != 0 {
		return ownf("the input is not whole, or the ceremony time is not in whole seconds")
	}
	if !files.IsDigest(in.LastRecordSHA256) {
		return ownf("the digest of the last record is not one")
	}
	if m.set, err = readCompanySet(in); err != nil {
		return err
	}
	if in.Sequence <= m.set.list.Sequence {
		return ownf("the trust sequence is not above that of the previous list")
	}
	if in.Time.Before(m.set.list.SignedAt) {
		return ownf("the ceremony time is before the previous root list")
	}
	answer, err := m.set.judge(in)
	if err != nil {
		return err
	}
	if !answer.MayEnd() {
		return &CompanyRetireRefused{Label: in.Label, Answer: answer}
	}
	for i, r := range m.set.list.Roots {
		pub, ok := m.set.roots[r.Label].PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return ownf("the certificate of %s does not hold an ECDSA key", r.Label)
		}
		m.public[CompanyKey{r.Label, port.PurposeX509Root}] = pub
		m.certs[r.Label], m.labels = m.set.certs[i], append(m.labels, r.Label)
	}
	m.plan = PlanCompanyRetireSignatures(m.labels, slices.Collect(maps.Keys(m.set.crls)), in.Label, in.Sequence)
	// What is wrong with the history or a CRL is found before a touch.
	for _, l := range m.labels {
		if params, ok := m.set.nextCRL(in, l); ok {
			if _, err := pki.CRLTBS(params); err != nil {
				return ownErr(err, "the next CRL of %s cannot be made", l)
			}
		}
	}
	_, err = m.draft()
	return err
}

// nextCRL is what the next CRL of the label is made from. ok is false for a key that has none, and for the key that ends,
// whose CRL is no longer written.
func (s *companySet) nextCRL(in CompanyRetireIn, label string) (p pki.CRLParams, ok bool) {
	before := s.crls[label]
	if before == nil || label == in.Label {
		return pki.CRLParams{}, false
	}
	p = pki.CRLParams{Root: s.roots[label].Raw, Sequence: in.Sequence, CeremonyTime: in.Time, Previous: before.DER}
	for _, e := range before.Entries {
		// A list does not hold the end of a revoked certificate. With this time the entry stays: an entry of a certificate
		// that ended does no harm, and a dropped one would make a revoked certificate count again.
		e.NotAfter = in.Time
		p.Entries = append(p.Entries, e)
	}
	return p, true
}

// draft is the next list: every key but the one that ends, with the certificates and the primaries that they have.
func (m *companyRetirer) draft() (*trustset.Draft, error) {
	in := m.retire
	next := trustset.Input{Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256, SignedAt: in.Time,
		Certificates: map[string][]byte{}, OpenPGPCertificates: map[string][]byte{},
		Previous: in.Previous[trustset.RootListFile], Earlier: in.Earlier, DeadNumbers: in.DeadNumbers}
	for i, r := range m.set.list.Roots {
		if r.Label == in.Label {
			next.Departures = append(next.Departures, trustset.Departure{X509SPKISHA256: r.X509SPKISHA256, Leave: trustset.LeaveRetired})
			continue
		}
		next.Roots = append(next.Roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
		next.Certificates[r.Label], next.OpenPGPCertificates[r.Label] = m.set.certs[i], bytes.Join(m.set.keys[i], nil)
	}
	d, err := trustset.NewDraft(next)
	if err != nil {
		return nil, ownErr(err, "the next root list cannot be made from this history")
	}
	if d.Kind() != trustset.KindRetire || !slices.Equal(d.Required(), m.labels) {
		return nil, ownf("the next root list does not end one key that every active key signs for")
	}
	return d, nil
}

// turnSigner is the signer of one key of the list. It asks for the card when the list asks for the signature, so no card
// is asked for before its turn.
type turnSigner struct {
	label string
	cert  *x509.Certificate
	turn  func() (trustset.Signer, error)
}

func (s turnSigner) Label() string                  { return s.label }
func (s turnSigner) Certificate() *x509.Certificate { return s.cert }

func (s turnSigner) SignES384(input []byte) ([]byte, error) {
	signer, err := s.turn()
	if err != nil {
		return nil, err
	}
	return signer.SignES384(input)
}

// sign makes the signatures of the plan and the next trust set.
func (m *companyRetirer) sign(ctx context.Context) (*trustset.Set, error) {
	d, err := m.draft()
	if err != nil {
		return nil, err
	}
	// An error of the caller is returned as it is: Sign keeps only its text.
	var stopped error
	var now CompanySignature
	var signers []trustset.Signer
	for _, l := range m.labels {
		signers = append(signers, turnSigner{label: l, cert: m.set.roots[l], turn: func() (trustset.Signer, error) {
			var g *gateSigner
			if stopped = m.signCRL(ctx, l); stopped == nil {
				now, g, stopped = m.next(ctx, kindRootList, l)
			}
			if stopped != nil {
				return nil, stopped
			}
			return m.trustsetSigner(l, g)
		}})
	}
	set, err := d.Sign(signers, func(signed trustset.Signed) error {
		stopped = m.count(now, signed.SignatureSHA256)
		return stopped
	})
	if stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, ownErr(err, "the next trust set was not made")
	}
	return set, nil
}

// signCRL signs the CRL of a key that stays again, with the number of the new trust set.
func (m *companyRetirer) signCRL(ctx context.Context, l string) error {
	params, ok := m.set.nextCRL(m.retire, l)
	if !ok {
		return nil
	}
	tbs, err := pki.CRLTBS(params)
	if err != nil {
		return ownErr(err, "the CRL of %s was not planned", l)
	}
	s, g, err := m.next(ctx, files.KindCRL, l)
	if err != nil {
		return err
	}
	sig, err := pki.SignCRL(nil, g, params, tbs)
	if err != nil {
		return ownErr(err, "the CRL of %s was not signed", l)
	}
	der, err := pki.AssembleCRL(tbs, sig, params.Root)
	if err != nil {
		return ownErr(err, "the CRL of %s was not made", l)
	}
	m.crls[l] = pki.EncodeCRL(der)
	return m.count(s, digestHex(sig))
}

// stays reports whether a vouch file is copied to the next set. One by the key that ends, or for it, is not, and one for
// the key that took its place is not either: the overlap is over (docs/reference/transitions.md).
func (v companyVouch) stays(in CompanyRetireIn) bool {
	return v.by != in.Label && v.label != in.Label && v.label != in.ReplacedBy
}

// result puts the files together and gives them out only when the judge accepts them.
func (m *companyRetirer) result(set *trustset.Set) (*CompanyMade, error) {
	if m.made != len(m.plan) {
		return nil, ownf("not every signature of the plan was made")
	}
	made := &CompanyMade{SetDir: trustDir + "/" + set.Name()}
	add := func(name string, data []byte) {
		made.Files = append(made.Files, CompanyFile{Path: made.SetDir + "/" + name, Data: data})
	}
	for _, f := range set.Files() {
		add(f.Name, f.Data)
	}
	for l, data := range m.crls {
		add(companyCRLName(l), data)
	}
	for name, v := range m.set.vouches {
		if v.stays(m.retire) {
			add(name, slices.Clone(m.set.files[name]))
		}
	}
	slices.SortFunc(made.Files, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
	if err := judgeCompanyRetire(m.retire, made); err != nil {
		return nil, err
	}
	return made, nil
}
