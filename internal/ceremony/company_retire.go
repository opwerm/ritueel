package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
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
// no card, asks no person and writes no file. company_retire_check.go judges the bytes before they are given out.

// PlanCompanyRetireSignatures lists every signature of the ceremony that ends the key retired, in the order that they are
// made. active are all active root keys, the one that ends included, and crls those of them that sign a CRL. In label
// order each key that stays signs its next CRL, when it signs one, and then the root list, so each card is used in one
// stretch. No host takes the list before the last signature.
func PlanCompanyRetireSignatures(active, crls []string, retired string, sequence int64) []CompanySignature {
	var out []CompanySignature
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	add := func(l, kind, file string) {
		out = append(out, CompanySignature{N: len(out) + 1, Label: l, Purpose: port.PurposeX509Root, Kind: kind, File: set + file})
	}
	for _, l := range slices.Sorted(slices.Values(active)) {
		if l != retired && slices.Contains(crls, l) {
			add(l, kindCRL, crlFileName(l))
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
	// CertificateOnly is the marker of the plan of the birth: a root without an OpenPGP primary. Address is empty then.
	CertificateOnly bool
	// Time is the ceremony time, in whole seconds.
	Time time.Time
	// Sequence is the trust sequence of the new set, and LastRecordSHA256 the end of the history.
	Sequence         int64
	LastRecordSHA256 string
	// Previous are all files of the newest trust set, by their name in it.
	Previous map[string][]byte
	// Entries are the entries that the next CRL of each key must have, by its label: those of [NextCRLEntries].
	Entries map[string][]pki.CRLEntry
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
	// extras are the vouches of the set before that are carried on, and with them the CRLs that this ceremony makes.
	extras companyExtras
}

// RetireCompanyKey makes the signatures of [PlanCompanyRetireSignatures], each once and in order, and the next trust set.
// It refuses with a [*CompanyRetireRefused] before a key is asked when something holds the key ([JudgeCompanyRetire]).
// The result is judged, and returned only when the judge accepts it. Any error gives no result, and nothing is tried
// again: the key that was to end is then as active as before.
func RetireCompanyKey(ctx context.Context, in CompanyRetireIn) (made *CompanyMade, err error) {
	m := &companyRetirer{retire: in, companyMaker: companyMaker{
		in:      CompanyMakeIn{Signer: in.Signer, Before: in.Before, After: in.After},
		signers: map[CompanyKey]*gateSigner{}, public: map[CompanyKey]*ecdsa.PublicKey{}, certs: map[string][]byte{},
	}}
	err = guardMake("card or key", func() error {
		if in.Signer == nil {
			return ownf("the input is not whole, or the ceremony time is not in whole seconds")
		}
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

// CheckCompanyRetire refuses everything that [RetireCompanyKey] can refuse before a card is asked, with the signatures that
// it would make. The plan of the ceremony is held to it. Signer is not looked at.
func CheckCompanyRetire(in CompanyRetireIn) ([]CompanySignature, error) {
	m := &companyRetirer{retire: in, companyMaker: companyMaker{public: map[CompanyKey]*ecdsa.PublicKey{}, certs: map[string][]byte{}}}
	if err := m.check(); err != nil {
		return nil, err
	}
	return m.plan, nil
}

// check is [CheckCompanyRetire]. It keeps what the signing needs of the keys.
func (m *companyRetirer) check() (err error) {
	in := m.retire
	if in.Time.IsZero() || in.Time.Nanosecond() != 0 {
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
	if m.extras, err = m.set.stay(in); err != nil {
		return err
	}
	for i, r := range m.set.list.Roots {
		pub, ok := m.set.roots[r.Label].PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return ownf("the certificate of %s does not hold an ECDSA key", r.Label)
		}
		m.public[CompanyKey{r.Label, port.PurposeX509Root}] = pub
		m.certs[r.Label], m.labels = m.set.certs[i], append(m.labels, r.Label)
	}
	crls := in.crlLabels(m.set.companyOld)
	m.plan = PlanCompanyRetireSignatures(m.labels, crls, in.Label, in.Sequence)
	// What is wrong with the history or a CRL is found before a touch.
	for _, l := range crls {
		if _, _, err := m.ownCRL(l).nextCRL(); err != nil {
			return err
		}
	}
	_, err = m.draft()
	return err
}

// crlLabels are the labels of the keys that sign a CRL in this ceremony, in order: each one that stays and has a CRL, or
// must revoke a certificate in its first one. Every active key signs the root list, and a key signs its CRL at each ceremony
// in which it signs (record 0006, rule 24). The CRL of the key that ends is no longer written.
func (in CompanyRetireIn) crlLabels(old *companyOld) (labels []string) {
	for i, r := range old.list.Roots {
		if i != old.at && (in.Previous[crlFileName(r.Label)] != nil || len(in.Entries[r.Label]) > 0) {
			labels = append(labels, r.Label)
		}
	}
	return labels
}

// stay are the vouches of the set before that the new one keeps: each one of a key that stays for another that stays, until
// it ends. Its CRLs are left out, because each key that stays signs its next one.
func (s *companySet) stay(in CompanyRetireIn) (companyExtras, error) {
	previous, _ := extrasOf(in.Previous)
	x, err := previous.carried(s.companyOld, in.Time)
	if err != nil {
		return x, err
	}
	x.crls = map[string][]byte{}
	maps.DeleteFunc(x.vouches, func(name string, _ []byte) bool {
		label, by, _ := files.VouchLabels(name)
		return label == in.Label || by == in.Label
	})
	return x, nil
}

// ownCRL is the part of a vouch that the CRL of the key of the label needs.
func (m *companyRetirer) ownCRL(label string) companyVouch {
	return companyVouch{Time: m.retire.Time, Sequence: m.retire.Sequence, By: label, Signer: m.certs[label],
		CRL: m.retire.Previous[crlFileName(label)], Entries: m.retire.Entries[label]}
}

// draft is the next list: every key but the one that ends, with the certificates and the primaries that they have.
func (m *companyRetirer) draft() (*trustset.Draft, error) {
	in := m.retire
	next := trustset.Input{Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256, SignedAt: in.Time, Certificates: map[string][]byte{},
		Previous: in.Previous[trustset.RootListFile], Earlier: in.Earlier, DeadNumbers: in.DeadNumbers}
	if !in.CertificateOnly {
		next.OpenPGPCertificates = map[string][]byte{}
	}
	for i, r := range m.set.list.Roots {
		if r.Label == in.Label {
			next.Departures = append(next.Departures, trustset.Departure{X509SPKISHA256: r.X509SPKISHA256, Leave: trustset.LeaveRetired})
			continue
		}
		next.Roots = append(next.Roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
		next.Certificates[r.Label] = m.set.certs[i]
		if !in.CertificateOnly {
			next.OpenPGPCertificates[r.Label] = bytes.Join(m.set.keys[i], nil)
		}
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
		signers = append(signers, listSigner{label: l, cert: m.set.roots[l], ask: func() (trustset.Signer, error) {
			if m.made < len(m.plan) && m.plan[m.made].Kind == kindCRL {
				if m.extras.crls[l], stopped = m.signNextCRL(ctx, m.ownCRL(l)); stopped != nil {
					return nil, stopped
				}
			}
			var g *gateSigner
			if now, g, stopped = m.next(ctx, kindRootList, l); stopped != nil {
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
	for name, data := range m.extras.files() {
		add(name, slices.Clone(data))
	}
	slices.SortFunc(made.Files, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
	if err := judgeCompanyRetire(m.retire, made); err != nil {
		return nil, err
	}
	return made, nil
}
