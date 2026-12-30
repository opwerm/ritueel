package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the artifacts of the yearly renewal of a company's root (record 0007, rules 15, 18 and 19): one of
// its two root cards issues its X.509 root certificate again over the same key and subject with a new serial, signs
// the self-signature of its OpenPGP primary again and signs the next root list. Everything of the other key is copied
// byte for byte. It opens no card, asks no person and writes no file. company_renew_check.go judges the bytes before
// they are given out.

// PlanCompanyRenewalSignatures lists the signatures of a renewal by the card of the label, in the order that they are
// made. As at the birth, the OpenPGP primary signs before the X.509 root. Each signature takes one touch.
func PlanCompanyRenewalSignatures(label string, sequence int64) []CompanySignature {
	return planCompanyRenewalSignatures(label, sequence, false)
}

// planCompanyRenewalSignatures is [PlanCompanyRenewalSignatures]; with certificateOnly the root has no OpenPGP primary,
// so there is no self-signature.
func planCompanyRenewalSignatures(label string, sequence int64, certificateOnly bool) []CompanySignature {
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	if certificateOnly {
		return []CompanySignature{
			{N: 1, Label: label, Purpose: port.PurposeX509Root, Kind: kindRootCertificate, File: set + trustset.CABundleFile},
			{N: 2, Label: label, Purpose: port.PurposeX509Root, Kind: kindRootList, File: set + trustset.RootListJWSFile},
		}
	}
	return []CompanySignature{
		{N: 1, Label: label, Purpose: port.PurposeOpenPGPPrimary, Kind: kindPrimarySelf, File: set + trustset.KeyringFile},
		{N: 2, Label: label, Purpose: port.PurposeX509Root, Kind: kindRootCertificate, File: set + trustset.CABundleFile},
		{N: 3, Label: label, Purpose: port.PurposeX509Root, Kind: kindRootList, File: set + trustset.RootListJWSFile},
	}
}

// CompanyRenewIn is what [RenewCompany] needs.
type CompanyRenewIn struct {
	// Name and Address are the name and the release address of ritueel.yaml, and Test its test mark. They must be the
	// ones that the certificates and the user IDs of the previous set carry: a renewal changes no subject.
	Name, Address string
	Test          bool
	// CertificateOnly is the marker of the plan of the birth: a root without an OpenPGP primary. Address and
	// PreviousKeyring are then empty. It is never taken from a keyring that is not there.
	CertificateOnly bool
	// Time is the ceremony time, in whole seconds.
	Time time.Time
	// Sequence is the trust sequence of the new set, and LastRecordSHA256 the end of the history.
	Sequence         int64
	LastRecordSHA256 string
	// PreviousList, PreviousCABundle and PreviousKeyring are root-list.json, ca-bundle.pem and keyring.gpg of the
	// newest trust set.
	PreviousList, PreviousCABundle, PreviousKeyring []byte
	// PreviousCRLs are the CRL files of that set by the label of their key, and PreviousVouches its vouches by their name
	// in the set.
	PreviousCRLs, PreviousVouches map[string][]byte
	// Earlier and DeadNumbers are the history of the root lists, as trustset.Input takes them.
	Earlier     []history.RootList
	DeadNumbers []int64
	// Label is the key that renews: the card that signs.
	Label string
	// Serial is the serial of the new certificate, from the plan.
	Serial *big.Int
	// Intermediate is the intermediate that the key signs beside its renewal, or nil (intermediate_make.go).
	Intermediate *CompanyIntermediateIn
	// Entries are the entries that the CRL of Label must have, when it signs one: those of [NextCRLEntries].
	Entries []pki.CRLEntry
	// VouchFor is the added key that the key that renews vouches for again, and CrossSerial the serial of its new
	// cross-certificate, from the plan. Both are empty in a renewal outside an overlap.
	VouchFor    string
	CrossSerial *big.Int
	// Signer, Before and After are as in [CompanyMakeIn]. Signer is asked for the keys of Label only.
	Signer func(ctx context.Context, key CompanyKey) (crypto.Signer, error)
	Before func(CompanySignature) error
	After  func(s CompanySignature, signatureSHA256 string) error
}

// companyOld is what the previous trust set holds, as [readCompanyOld] read it.
type companyOld struct {
	list *rootlist.List
	held *rootlist.Held
	// at is the place of the key that renews in the list.
	at int
	// certs are the DER certificates and keys the certificates of the keyring, as their packets, both in list order.
	certs     [][]byte
	keys      [][][]byte
	primaries []*openpgp.PrimaryKey
}

// keyringPackets cuts a file in the one form that ritueel writes into its packets.
func keyringPackets(file []byte) (packets [][]byte, ok bool) {
	for len(file) > 0 {
		if len(file) < 2 || file[0]&0xC0 != 0xC0 {
			return nil, false
		}
		start, n := 2, int(file[1])
		switch {
		case n >= 224:
			return nil, false
		case n >= 192:
			if len(file) < 3 {
				return nil, false
			}
			start, n = 3, (n-192)<<8+int(file[2])+192
		}
		if len(file) < start+n {
			return nil, false
		}
		packets, file = append(packets, file[:start+n]), file[start+n:]
	}
	return packets, true
}

// readCompanyOld reads the previous trust set and holds it to the name, the address and the test mark of the input.
func readCompanyOld(in CompanyRenewIn) (*companyOld, error) {
	held, err := rootlist.ParseHeld(in.PreviousList)
	if err != nil {
		return nil, ownErr(err, "the previous root list cannot be read")
	}
	old := &companyOld{list: held.List, held: held}
	old.at = slices.IndexFunc(old.list.Roots, func(r rootlist.Root) bool { return r.Label == in.Label })
	if old.at < 0 {
		return nil, ownf("the previous root list has no key of the label %q", in.Label)
	}
	if v := rootlist.VerifyCABundle(in.PreviousCABundle, old.list); !v.Accepted {
		return nil, ownf("the previous CA bundle does not fit the previous root list: %s", v.Detail)
	}
	if in.CertificateOnly {
		if in.Address != "" || len(in.PreviousKeyring) != 0 ||
			slices.ContainsFunc(old.list.Roots, func(r rootlist.Root) bool { return r.OpenPGPFingerprint != "" }) {
			return nil, ownf("a certificate root has no release address, no keyring and no OpenPGP fingerprint, and the previous set has one")
		}
	} else if err := old.readKeyring(in.PreviousKeyring); err != nil {
		return nil, err
	}
	rest := in.PreviousCABundle
	for i, r := range old.list.Roots {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil || !in.CertificateOnly && (i >= len(old.keys) || len(old.keys[i]) < 3) {
			return nil, ownf("the previous trust set has not a certificate of each kind for the key %s", r.Label)
		}
		old.certs = append(old.certs, block.Bytes)
		cn, uid, err := companyTexts(in.CertificateOnly, in.Name, in.Address, r.Label, in.Test)
		if err != nil {
			return nil, ownErr(err, "the name, the label or the release address is refused")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || cert.Subject.CommonName != cn {
			return nil, ownf("the certificate of %s does not name the root of ritueel.yaml: a renewal changes no subject", r.Label)
		}
		if in.CertificateOnly {
			continue
		}
		if got := old.keys[i][1]; got[0]&0x3F != 13 || !bytes.HasSuffix(got, []byte(uid)) || len(got) != len(uid)+headerLength(got) {
			return nil, ownf("the user ID of %s does not name the root and the release address of ritueel.yaml: a renewal changes neither", r.Label)
		}
	}
	return old, nil
}

// readKeyring reads the previous keyring against the list, and cuts it into the certificates of the keys.
func (old *companyOld) readKeyring(keyring []byte) (err error) {
	var entries []openpgp.KeyringEntry
	for _, r := range old.list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	if old.primaries, err = openpgp.ReadKeyring(keyring, entries); err != nil {
		return ownErr(err, "the previous keyring does not fit the previous root list")
	}
	packets, ok := keyringPackets(keyring)
	if !ok {
		return ownf("the previous keyring is not in the one form that ritueel writes")
	}
	for _, p := range packets {
		if p[0]&0x3F == 6 {
			old.keys = append(old.keys, nil)
		}
		if len(old.keys) == 0 {
			return ownf("the previous keyring does not start with a key")
		}
		old.keys[len(old.keys)-1] = append(old.keys[len(old.keys)-1], p)
	}
	return nil
}

// certificateOnly reports whether the set is that of a certificate root: [readCompanyOld] read no keyring.
func (old *companyOld) certificateOnly() bool { return len(old.keys) == 0 }

// draftInput are the roots and the certificates of the next list as they stand in the previous set. A certificate root
// has no OpenPGP certificates, so that map is nil.
func (old *companyOld) draftInput() (roots []trustset.Root, certs, primaries map[string][]byte) {
	certs = map[string][]byte{}
	if !old.certificateOnly() {
		primaries = map[string][]byte{}
	}
	for j, r := range old.list.Roots {
		roots = append(roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
		certs[r.Label] = old.certs[j]
		if primaries != nil {
			primaries[r.Label] = bytes.Join(old.keys[j], nil)
		}
	}
	return roots, certs, primaries
}

// headerLength is the length of the header of a packet that [keyringPackets] cut.
func headerLength(p []byte) int {
	if p[1] >= 192 {
		return 3
	}
	return 2
}

// primaryEnd is the end that the newest self-signature of a certificate of the keyring gives.
func primaryEnd(packets [][]byte, created time.Time) (time.Time, error) {
	p, err := packet.Read(bytes.NewReader(packets[len(packets)-1]))
	sig, ok := p.(*packet.Signature)
	if err != nil || !ok || sig.KeyLifetimeSecs == nil {
		return time.Time{}, ownf("the newest self-signature of an OpenPGP primary cannot be read")
	}
	return created.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second), nil
}

// companyRenewer is one run of [RenewCompany].
type companyRenewer struct {
	companyMaker
	renew CompanyRenewIn
	old   *companyOld
	end   time.Time
	// intermediate is the DER certificate of the intermediate.
	intermediate []byte
	// extras are the CRLs and the vouches of the next trust set (company_renew_vouch.go).
	extras companyExtras
}

// RenewCompany makes the signatures of [PlanCompanyRenewalSignatures], and those of an intermediate and a CRL when the
// input asks for them, each once and in order, and the next trust set. The result is judged, and returned only when the
// judge accepts it. Any error gives no result, and nothing is tried again.
func RenewCompany(ctx context.Context, in CompanyRenewIn) (made *CompanyMade, err error) {
	m := &companyRenewer{renew: in, companyMaker: companyMaker{
		in:      CompanyMakeIn{Signer: in.Signer, Before: in.Before, After: in.After},
		plan:    in.signatures(),
		signers: map[CompanyKey]*gateSigner{}, public: map[CompanyKey]*ecdsa.PublicKey{},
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
		return nil, fmt.Errorf("the renewal of the company's root was not made: %w", err)
	}
	return made, nil
}

// check refuses everything that can be seen before a key is asked.
func (m *companyRenewer) check() (err error) {
	in := m.renew
	if in.Signer == nil || in.Time.IsZero() || in.Time.Nanosecond() != 0 {
		return ownf("the input is not whole, or the ceremony time is not in whole seconds")
	}
	if m.old, err = readCompanyOld(in); err != nil {
		return err
	}
	if m.end, err = companyKeyEnd(in.Time); err != nil {
		return err
	}
	if in.Sequence <= m.old.list.Sequence {
		return ownf("the trust sequence is not above that of the previous list")
	}
	if err := pki.CheckSerial(in.Serial); err != nil {
		return ownErr(err, "the serial of the new certificate is refused")
	}
	for i, der := range m.old.certs {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ownErr(err, "a previous certificate does not parse")
		}
		if cert.SerialNumber.Cmp(in.Serial) == 0 {
			return ownf("the serial of the new certificate is one that a certificate has already")
		}
		if i != m.old.at {
			continue
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return ownf("the certificate of %s does not hold an ECDSA key", in.Label)
		}
		m.public[CompanyKey{in.Label, port.PurposeX509Root}] = pub
		if in.CertificateOnly {
			if !m.end.After(cert.NotAfter) {
				return ownf("the renewal would not give the certificate of %s a later end", in.Label)
			}
			continue
		}
		end, err := primaryEnd(m.old.keys[i], m.old.primaries[i].Created())
		if err != nil {
			return err
		}
		if !m.end.After(cert.NotAfter) || !m.end.After(end) {
			return ownf("the renewal would not give the certificate and the primary of %s a later end", in.Label)
		}
		m.public[CompanyKey{in.Label, port.PurposeOpenPGPPrimary}] = m.old.primaries[i].PublicKey()
	}
	if err := m.checkExtras(); err != nil {
		return err
	}
	// The next list with the certificates as they are: what is wrong with the history is found before a touch.
	_, err = m.draft(nil, nil)
	return err
}

// draft is the next list, with the previous certificates, and with cert and self, when they are given, in the place
// of the certificate of the key that renews and after its self-signatures.
func (m *companyRenewer) draft(cert, self []byte) (*trustset.Draft, error) {
	in := m.renew
	roots, certs, primaries := m.old.draftInput()
	if cert != nil {
		certs[in.Label] = cert
		if !in.CertificateOnly {
			primaries[in.Label] = append(primaries[in.Label], self...)
		}
	}
	d, err := trustset.NewDraft(trustset.Input{Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256, SignedAt: in.Time,
		Roots: roots, Certificates: certs, OpenPGPCertificates: primaries, Previous: in.PreviousList, Earlier: in.Earlier, DeadNumbers: in.DeadNumbers})
	if err != nil {
		return nil, ownErr(err, "the next root list cannot be made from this history")
	}
	return d, nil
}

// signSelf makes the self-signature of the OpenPGP primary with the later end.
func (m *companyRenewer) signSelf(ctx context.Context) ([]byte, error) {
	in, key := m.renew, m.old.primaries[m.old.at]
	_, uid, err := companyKeyNames(in.Name, in.Address, in.Label, in.Test)
	if err != nil {
		return nil, err
	}
	s, g, err := m.next(ctx, kindPrimarySelf, in.Label)
	if err != nil {
		return nil, err
	}
	self, err := openpgp.ExtendPrimary(nil, openpgp.PrimaryParams{Key: g, CreationTime: key.Created(), CeremonyTime: in.Time, ExpiresAt: m.end, UserID: uid})
	if err != nil {
		return nil, ownErr(err, "the self-signature of %s was not made", in.Label)
	}
	return self, m.count(s, digestHex(self))
}

// sign makes the signatures of the plan and the next trust set.
func (m *companyRenewer) sign(ctx context.Context) (*trustset.Set, error) {
	in, i := m.renew, m.old.at
	var self []byte
	if !in.CertificateOnly {
		var err error
		if self, err = m.signSelf(ctx); err != nil {
			return nil, err
		}
		if err := m.signCertificationAgain(ctx); err != nil {
			return nil, err
		}
	}

	s, g, err := m.next(ctx, kindRootCertificate, in.Label)
	if err != nil {
		return nil, err
	}
	pub := m.public[CompanyKey{in.Label, s.Purpose}]
	params := pki.RootParams{Name: in.Name, Label: in.Label, Test: in.Test, CeremonyTime: in.Time, Key: pub, Serial: in.Serial}
	tbs, err := pki.RootTBS(params)
	if err != nil {
		return nil, ownErr(err, "the root certificate of %s was not planned", in.Label)
	}
	sig, err := pki.SignRoot(nil, g, params, tbs)
	if err != nil {
		return nil, ownErr(err, "the root certificate of %s was not signed", in.Label)
	}
	cert, err := pki.Assemble(tbs, sig, pub)
	if err != nil {
		return nil, ownErr(err, "the root certificate of %s was not made", in.Label)
	}
	if err := m.count(s, digestHex(sig)); err != nil {
		return nil, err
	}

	if err := m.signExtras(ctx); err != nil {
		return nil, err
	}

	d, err := m.draft(cert, self)
	if err != nil {
		return nil, err
	}
	s, g, err = m.next(ctx, kindRootList, in.Label)
	if err != nil {
		return nil, err
	}
	// x5c is the certificate that the key had before this ceremony (docs/reference/root-list.md), so that a plan can
	// name the signing input before the certificate is signed.
	before, err := x509.ParseCertificate(m.old.certs[i])
	if err != nil {
		return nil, ownErr(err, "the previous certificate of %s does not parse", in.Label)
	}
	signer, err := trustset.NewKeySigner(in.Label, before, g)
	if err != nil {
		return nil, ownErr(err, "the signer of the root list was not made")
	}
	var stopped error
	set, err := d.Sign([]trustset.Signer{signer}, func(signed trustset.Signed) error {
		stopped = m.count(s, signed.SignatureSHA256)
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
func (m *companyRenewer) result(set *trustset.Set) (*CompanyMade, error) {
	if m.made != len(m.plan) {
		return nil, ownf("not every signature of the plan was made")
	}
	made := &CompanyMade{SetDir: trustDir + "/" + set.Name()}
	for _, f := range set.Files() {
		made.Files = append(made.Files, CompanyFile{Path: made.SetDir + "/" + f.Name, Data: f.Data})
	}
	for name, data := range m.extras.files() {
		made.Files = append(made.Files, CompanyFile{Path: made.SetDir + "/" + name, Data: data})
	}
	if m.renew.Intermediate != nil {
		var err error
		if made.Answer, err = m.answerFiles(); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(made.Files, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
	if err := judgeCompanyRenewal(m.renew, made); err != nil {
		return nil, err
	}
	return made, nil
}
