package files

import (
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/wanted"
)

// The formats of the ceremony that ends an old root key of a company (record 0007, rules 5 and 8; record 0019, rules 13
// to 15): the change retire-company-key and the member company_retire of a plan (docs/reference/ceremony-record.md, "The
// end of a root key"). They make the plan and the record version 2: see version2.go.

const (
	// ChangeRetireCompanyKey is the change that ends one root key of a company in good order. Its object is the label of the
	// key. A ceremony with this change has no other: a change of the root keys runs alone.
	ChangeRetireCompanyKey = "retire-company-key"

	memberCompanyRetire = "company_retire"

	// carriedLeft is how long what another key gave must still be valid when the old key ends.
	carriedLeft = 30 * 24 * time.Hour
)

// CompanyRetirePlan is the member company_retire of a plan. It holds no secret.
type CompanyRetirePlan struct {
	// CertificateOnly is true when the root is a certificate root, whose keys have no GPG half.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	// Name, ReleaseAddress and Test are those of the certificates and the primaries that the company has. A certificate
	// root has no release address.
	Name           string `json:"name"`
	ReleaseAddress string `json:"release_address,omitempty"`
	Test           bool   `json:"test"`
	// PreviousSet is the trust set that the ceremony starts from, trust/<n>-<8>.
	PreviousSet string `json:"previous_set"`
	// Label is the root key that ends. It is one of the signers.
	Label string `json:"label"`
	// Signers are all active root keys, in label order. Each one signs the next root list.
	Signers []CompanyRetireSigner `json:"signers"`
	// ListEnds is the end of the next root list, and CRLEnds that of the CRLs. It stands when Writes has a CRL, and only then.
	ListEnds string `json:"list_ends"`
	CRLEnds  string `json:"crl_ends,omitempty"`
	// RevokedCertificates are the cross-certificates for the key that have not ended. Each one is revoked by this ceremony, in
	// the CRL of the key that signed it.
	RevokedCertificates []CompanyRevokedCertificate `json:"revoked_certificates,omitempty"`
	// ReplacedBy is the label of the signer that took the place of the key, and OverlapUntil the day that the person named
	// there. A set that gets smaller has neither.
	ReplacedBy   string `json:"replaced_by,omitempty"`
	OverlapUntil string `json:"overlap_until,omitempty"`
	// RetireOn is the day that the person moved the end to, and RetireReason why. A set that gets smaller has both.
	RetireOn     string `json:"retire_on,omitempty"`
	RetireReason string `json:"retire_reason,omitempty"`
	// Carried says for each thing that the old key signed, or that every key must sign, which other key carries it.
	Carried []CompanyCarried `json:"carried,omitempty"`
	// NotSeen are the codes of what no program can check. The words of the plan have the sentence of each (package keyend).
	NotSeen []string `json:"not_seen"`
	// Writes are the files that the run writes into the bundle; a "*" stands for what the ceremony gives.
	Writes []string `json:"writes"`
}

// CompanyRetireSigner is an active root key and the card that holds it.
type CompanyRetireSigner struct {
	Label string `json:"label"`
	// X509 and OpenPGP are the pin and the fingerprint of the key. A key of a certificate root has no fingerprint.
	X509    string `json:"x509"`
	OpenPGP string `json:"openpgp,omitempty"`
	Store   string `json:"store"`
	// Card is the name of the card file, CardSerial the serial of the card and Row the row of the keys.
	Card       string `json:"card"`
	CardSerial string `json:"card_serial"`
	Row        int64  `json:"row"`
}

// CompanyCarried is one thing that depended on the old key: what it is, the other key that carries it, the serial of the
// certificate that this key gave for it, and the end of that certificate.
type CompanyCarried struct {
	Object            string `json:"object"`
	Type              string `json:"type"`
	By                string `json:"by"`
	CertificateSerial string `json:"certificate_serial"`
	Until             string `json:"until"`
}

// CompanyRevokedCertificate is a cross-certificate for the old key: the key that signed it and now revokes it, its serial and
// its end.
type CompanyRevokedCertificate struct {
	By                string `json:"by"`
	CertificateSerial string `json:"certificate_serial"`
	Until             string `json:"until"`
}

// CompanyRetireLabel reads a list that is exactly the change of a root key that ends and returns its label.
func CompanyRetireLabel(changes []any) (label string, ok bool) {
	label, ok = oneChange(changes, ChangeRetireCompanyKey)
	if !ok || (checker{}).label("applies", label) != nil {
		return "", false
	}
	return label, true
}

// SetFiles are the names of the files that the run writes in its trust set: those of every set, and the CRLs and the
// vouches among the writes of the plan.
func (r *CompanyRetirePlan) SetFiles() []string {
	return append(CompanySetFiles(r.CertificateOnly), setExtras(r.Writes)...)
}

// SetFile reports whether the run writes a file of the name, below the folder of its trust set.
func (r *CompanyRetirePlan) SetFile(name string) bool { return slices.Contains(r.SetFiles(), name) }

// CRLLabels are the labels of the keys that sign their next CRL in the ceremony, in label order: the CRLs among the writes.
func (r *CompanyRetirePlan) CRLLabels() (labels []string) {
	set := r.SetFiles()
	for _, s := range r.Signers {
		if r.stays(s.Label) && slices.Contains(set, CRLFile(s.Label)) {
			labels = append(labels, s.Label)
		}
	}
	return labels
}

// companyRetirePlan checks the plan of a root key that ends.
func (c checker) companyRetirePlan(data []byte, p *Plan) error {
	const at = memberCompanyRetire + "."
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	r := p.CompanyRetire
	if r == nil {
		return c.missing(memberCompanyRetire)
	}
	label, ok := CompanyRetireLabel(p.Applies)
	if !ok || r.Label != label {
		return bad("applies", "a plan with %s applies the one change %s of its key, and no other", memberCompanyRetire, ChangeRetireCompanyKey)
	}
	if p.TrustSequence == nil {
		return c.missing("trust_sequence")
	}
	if err := c.refuseMembers(data, "is absent in the plan of a root key that ends", "root", "root_reason", "inputs", "requests", "births", "adoption",
		"bindings", "card_setup", "encryption_key", "card_load", "card_adoption", "card_secrets_answer", "main_key_birth", "company_birth", "cloud_birth",
		"company_add", "card_revocation", "subkey_changes", "renewal", "intermediate", memberWithoutRequests); err != nil {
		return err
	}
	if n, ok := setNumber(r.PreviousSet); !ok || n >= *p.TrustSequence {
		return bad(at+"previous_set", "is not trust/<n>-<8> with a number below trust_sequence")
	}
	for _, err := range []error{
		c.digest("last_record_sha256", p.LastRecordSHA256, true),
		c.time("ceremony_time", p.CeremonyTime, true),
		c.time(at+"list_ends", r.ListEnds, true),
		c.time(at+"crl_ends", r.CRLEnds, len(r.CRLLabels()) > 0),
	} {
		if err != nil {
			return err
		}
	}
	switch {
	case r.Name == "":
		return c.missing(at + "name")
	case r.CertificateOnly && r.ReleaseAddress != "":
		return bad(at+"release_address", "is absent in the plan of a certificate root: it is of a GPG release key")
	case r.ReleaseAddress == "" && !r.CertificateOnly:
		return c.missing(at + "release_address")
	case len(r.NotSeen) == 0:
		return c.missing(at + "not_seen")
	case len(r.Writes) == 0:
		return c.missing(at + "writes")
	}
	for i, code := range r.NotSeen {
		if err := c.word(at+"not_seen", code); err != nil {
			return err
		}
		if slices.Contains(r.NotSeen[:i], code) {
			return bad(at+"not_seen", "names one code twice")
		}
	}
	if err := c.companyRetireSigners(at+"signers", r); err != nil {
		return err
	}
	crls := r.CRLLabels()
	if r.CRLEnds != "" && len(crls) == 0 {
		return bad(at+"crl_ends", "stands only when writes has a CRL")
	}
	// What the set holds beside the files of every set is what the keys that stay signed: their CRLs, and their vouches for one
	// another.
	for _, name := range setExtras(r.Writes) {
		of, by, vouch := VouchLabels(name)
		switch {
		case vouch && r.stays(of) && r.stays(by) && slices.Contains(CompanyVouches(of, by, r.CertificateOnly), name):
		case !vouch && slices.ContainsFunc(crls, func(l string) bool { return CRLFile(l) == name }):
		default:
			return bad(at+"writes", "has a CRL or a vouch that is not of the keys that stay")
		}
	}
	if err := c.companyRetireDay(at, p); err != nil {
		return err
	}
	if err := c.companyRevokedCertificates(at+"revoked_certificates.", p, crls); err != nil {
		return err
	}
	return c.companyCarried(at+"carried.", p)
}

// companyRevokedCertificates holds each cross-certificate that the ceremony revokes to a key that signs a CRL in it. One that
// has ended is in no CRL.
func (c checker) companyRevokedCertificates(at string, p *Plan, crls []string) error {
	list := p.CompanyRetire.RevokedCertificates
	for i, x := range list {
		if !certificateSerial(x.CertificateSerial) {
			return formatError(c.what, at+"certificate_serial", whyCertificateSerial)
		}
		if err := c.time(at+"until", x.Until, true); err != nil {
			return err
		}
		switch {
		case !slices.Contains(crls, x.By):
			return formatError(c.what, at+"by", "is not the label of a root key that signs its CRL in this ceremony")
		case x.Until < p.CeremonyTime: // two times of this form are in the order of their texts
			return formatError(c.what, at+"until", "is before the ceremony time")
		case slices.ContainsFunc(list[:i], func(o CompanyRevokedCertificate) bool {
			return o.By == x.By && o.CertificateSerial == x.CertificateSerial
		}):
			return formatError(c.what, strings.TrimSuffix(at, "."), "names one certificate twice")
		}
	}
	return nil
}

// stays reports whether the label is a signer that does not end.
func (r *CompanyRetirePlan) stays(label string) bool {
	return label != r.Label && slices.ContainsFunc(r.Signers, func(s CompanyRetireSigner) bool { return s.Label == label })
}

// companyRetireSigners holds the signers to every active key once, each on a card of its own: the key that ends, and at
// least one that stays.
func (c checker) companyRetireSigners(at string, r *CompanyRetirePlan) error {
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	if len(r.Signers) < 2 || !slices.ContainsFunc(r.Signers, func(s CompanyRetireSigner) bool { return s.Label == r.Label }) {
		return bad(at, "are not the key that ends and at least one root key that stays: the last root key never ends")
	}
	var cards, serials []string
	first := companyFirstRowOf(r.CertificateOnly)
	for i, s := range r.Signers {
		for _, err := range []error{c.label(at+".label", s.Label), c.digest(at+".x509", s.X509, true)} {
			if err != nil {
				return err
			}
		}
		switch {
		case r.CertificateOnly && s.OpenPGP != "":
			return bad(at+".openpgp", "is absent in the plan of a certificate root: it is of a GPG release key")
		case !r.CertificateOnly && !isHex(s.OpenPGP, 40):
			return bad(at+".openpgp", "is not an OpenPGP fingerprint of 40 lower-case hexadecimal characters")
		case i > 0 && s.Label <= r.Signers[i-1].Label:
			return bad(at, "are not in label order, each once")
		case s.Store != StorePIV:
			return bad(at+".store", "is not piv")
		case wanted.ValidName(s.Card) != nil:
			return bad(at+".card", "is not the name of a card file")
		case !companySerial(s.CardSerial):
			return bad(at+".card_serial", "is not a serial of 1 to %d digits without leading zeros, other than 0", wanted.MaxSerialDigits)
		case s.Row < first || s.Row > lastKeyRow:
			return bad(at+".row", "is not a row from %d to %d: row 2 is that of an adoption", first, lastKeyRow)
		case slices.Contains(cards, s.Card) || slices.Contains(serials, s.CardSerial):
			return bad(at, "name one card for two root keys")
		}
		cards, serials = append(cards, s.Card), append(serials, s.CardSerial)
	}
	return nil
}

// companyRetireDay holds the key that takes the place and the day: the day that counts is over at the ceremony time.
func (c checker) companyRetireDay(at string, p *Plan) error {
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	r := p.CompanyRetire
	moved := r.RetireOn != ""
	reason := r.RetireReason
	switch {
	case (r.ReplacedBy == "") != (r.OverlapUntil == ""):
		return bad(at+"overlap_until", "stands with replaced_by, both or neither")
	case r.ReplacedBy != "" && !r.stays(r.ReplacedBy):
		return bad(at+"replaced_by", "is not the label of a root key that stays")
	case moved != (reason != ""):
		return bad(at+"retire_reason", "stands with retire_on, both or neither")
	case moved && wanted.RetireReasonFault(reason) != "":
		return bad(at+"retire_reason", "%s", wanted.RetireReasonFault(reason))
	case r.ReplacedBy == "" && !moved:
		return bad(at+"replaced_by", "is missing: a key that no other replaces ends with retire_on and retire_reason only")
	}
	for _, d := range []struct {
		member, day string
		counts      bool
	}{{"overlap_until", r.OverlapUntil, !moved}, {"retire_on", r.RetireOn, moved}} {
		if d.day == "" {
			continue
		}
		if err := c.day(at+d.member, d.day); err != nil {
			return err
		}
		// Two days of this form are in the order of their texts.
		if d.counts && d.day >= p.CeremonyTime[:len(time.DateOnly)] {
			return bad(at+d.member, "is not over at the ceremony time")
		}
	}
	return nil
}

// companyCarried holds each thing that depended on the old key to a key that stays, for 30 days or more.
func (c checker) companyCarried(at string, p *Plan) error {
	now, err := time.Parse(time.RFC3339, p.CeremonyTime)
	if err != nil {
		return formatError(c.what, "ceremony_time", "is not a time")
	}
	list := p.CompanyRetire.Carried
	for i, x := range list {
		if x.Object == "" {
			return c.missing(at + "object")
		}
		if !certificateSerial(x.CertificateSerial) {
			return formatError(c.what, at+"certificate_serial", whyCertificateSerial)
		}
		if slices.ContainsFunc(list[:i], func(o CompanyCarried) bool {
			return o.Object == x.Object && o.By == x.By && o.CertificateSerial == x.CertificateSerial
		}) {
			return formatError(c.what, strings.TrimSuffix(at, "."), "names one certificate twice for one thing")
		}
		for _, err := range []error{c.word(at+"type", x.Type), c.time(at+"until", x.Until, true)} {
			if err != nil {
				return err
			}
		}
		if !p.CompanyRetire.stays(x.By) {
			return formatError(c.what, at+"by", "is not the label of a root key that stays")
		}
		if until, err := time.Parse(time.RFC3339, x.Until); err != nil || until.Before(now.Add(carriedLeft)) {
			return formatError(c.what, at+"until", "is not 30 days or more after the ceremony time")
		}
	}
	return nil
}

// companyRetireRecord holds a record with the change of a root key that ends to its form.
func (c checker) companyRetireRecord(data []byte, r *Record) error {
	if !holdsChange(r.Applied, ChangeRetireCompanyKey) {
		return nil
	}
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	label, ok := CompanyRetireLabel(r.Applied)
	switch {
	case !ok || r.Command != CommandApply || r.Outcome != OutcomeCompleted:
		return bad("applied", "the end of a root key is the one change %s, in a record of an apply that was completed", ChangeRetireCompanyKey)
	case r.TrustSequence < 2:
		return bad("trust_sequence", "of the end of a root key is at least 2: it follows a trust set")
	case r.SignaturesSHA256 == "":
		return c.missing("signatures_sha256")
	case r.BirthsSHA256 != "" && r.BirthsSHA256 != Digest(nil):
		return bad("births_sha256", "of the end of a root key is the digest of an empty journal: it makes no key")
	case !retiredSetListed(r, label):
		return bad("artifacts", "are not the files of one trust set, of the number that trust_sequence says, with CRLs and vouches of keys that stay, and no other file")
	}
	// A key that ends in good order is not a revoked key, so the record has no removal authorisation (record 0007, rule 12).
	return c.refuseMembers(data, "is absent in the record of a root key that ends",
		"root", "root_reason", "requests", "revocations", "card_adoption", "card_secrets_answer", "overlap_until", "revokes")
}

// retiredSetListed reports whether the record lists one trust set without a file of the key that ended, and nothing else.
func retiredSetListed(r *Record, label string) bool {
	extras := r.SetExtras()
	for _, name := range extras {
		of, by, vouch := VouchLabels(name)
		if name == CRLFile(label) || vouch && (of == label || by == label || !slices.Contains(CompanyVouches(of, by, r.CertificateOnly), name)) {
			return false
		}
	}
	return companySetListed(r, extras...) && !slices.ContainsFunc(r.Artifacts, func(a FileRef) bool { return !strings.HasPrefix(a.Path, "trust/") })
}
