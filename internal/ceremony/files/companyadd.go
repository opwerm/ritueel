package files

import (
	"path"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/wanted"
)

// The formats of the ceremony that adds a root key to a company's root (record 0007, rules 5 to 9): the change
// add-company-key and the member company_add of a plan (docs/reference/ceremony-record.md, "An added root key").
// They make the plan, the record and the root.json of the new key version 2: see version2.go.

const (
	// ChangeAddCompanyKey is the change that adds one root key beside those that a company has. Its object is the label
	// of the new key. A ceremony with this change has no other: a change of the root keys runs alone.
	ChangeAddCompanyKey = "add-company-key"

	memberCompanyAdd = "company_add"
)

// CompanyAddPlan is the member company_add of a plan. It holds no secret.
type CompanyAddPlan struct {
	// CertificateOnly is true when the root is a certificate root. Its new key has no GPG half, as at its birth, and the
	// one vouch for it is the cross-certificate.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	// Name, ReleaseAddress and Test are those of the certificates and the primaries that the company has. A certificate
	// root has no release address.
	Name           string `json:"name"`
	ReleaseAddress string `json:"release_address,omitempty"`
	Test           bool   `json:"test"`
	// Store is the key store in which the new key is made: piv, the only one yet.
	Store string `json:"store"`
	// Ends is the end of the new root certificate and of the new OpenPGP primary.
	Ends string `json:"ends"`
	// PreviousSet is the trust set that the ceremony starts from, trust/<n>-<8>.
	PreviousSet string `json:"previous_set"`
	// Key is what is born, as at the birth of a company's root.
	Key CompanyKeyPlan `json:"key"`
	// Signers are the root keys that the company has, in label order. Each one signs the next root list.
	Signers []CompanyAddSigner `json:"signers"`
	// VouchedBy is the label of the signer that vouches for the new key, CrossSerial the serial of its
	// cross-certificate, VouchEnds the end of both vouches and CRLEnds that of its CRL.
	VouchedBy   string `json:"vouched_by"`
	CrossSerial string `json:"cross_serial"`
	VouchEnds   string `json:"vouch_ends"`
	CRLEnds     string `json:"crl_ends"`
	// Replaces is the label of the signer that the new key is to replace, and OverlapUntil the day on which the holder
	// wants that to be done. Nothing is ended by this ceremony. A key that is added and replaces none has neither.
	Replaces     string `json:"replaces,omitempty"`
	OverlapUntil string `json:"overlap_until,omitempty"`
	// LeftBehind are the keys that closed ceremonies may have left on cards that this one does not use, as at the birth.
	LeftBehind []LeftBehindKey `json:"left_behind,omitempty"`
	// Reasons are the reasons of the revocations that are made for the new key. A key of a certificate root has none.
	Reasons []string `json:"reasons,omitempty"`
	// Writes are the files that the run writes into the bundle; a "*" stands for what the ceremony gives.
	Writes []string `json:"writes"`
	// OutsideFiles are the names of the files that go to a folder apart. A plan names no folder.
	OutsideFiles []string `json:"outside_files"`
}

// CompanyAddSigner is a root key that the company has, and the card that holds it.
type CompanyAddSigner struct {
	Label string `json:"label"`
	// X509 and OpenPGP are the pin and the fingerprint of the key, which stay what they are. A key of a certificate root
	// has no fingerprint.
	X509    string `json:"x509"`
	OpenPGP string `json:"openpgp,omitempty"`
	Store   string `json:"store"`
	// Card is the name of the card file, CardSerial the serial of the card and Row the row of the keys.
	Card       string `json:"card"`
	CardSerial string `json:"card_serial"`
	Row        int64  `json:"row"`
}

// CompanyAddLabel reads a list that is exactly the change of an added root key and returns its label.
func CompanyAddLabel(changes []any) (label string, ok bool) {
	label, ok = oneChange(changes, ChangeAddCompanyKey)
	if !ok || (checker{}).label("applies", label) != nil {
		return "", false
	}
	return label, true
}

// CompanyVouchFiles are the names, below the folder of a trust set, of what the key by makes for the new key label: the
// certification of its primary, its cross-certificate, and the CRL of the key by.
func CompanyVouchFiles(label, by string) (vouch, cross, crl string) {
	return "vouches/openpgp-" + label + "-by-" + by + ".pgp", "vouches/x509-" + label + "-by-" + by + ".pem", CRLFile(by)
}

// CompanyVouches are the first two names of [CompanyVouchFiles], or the cross-certificate alone for a certificate root,
// whose keys have no primary that another key could certify.
func CompanyVouches(label, by string, certificateOnly bool) []string {
	vouch, cross, _ := CompanyVouchFiles(label, by)
	if certificateOnly {
		return []string{cross}
	}
	return []string{vouch, cross}
}

// SetFiles are the names of the files that the run writes in its trust set. The CRLs and the vouches that are carried on
// from the set before are among the writes of the plan.
func (a *CompanyAddPlan) SetFiles() []string {
	names := append(CompanySetFiles(a.CertificateOnly), CompanyVouches(a.Key.Label, a.VouchedBy, a.CertificateOnly)...)
	names = append(names, CRLFile(a.VouchedBy))
	for _, name := range setExtras(a.Writes) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// RootFile reports whether the run writes a file at the path under roots/: those of the new key, as at a birth, but no
// pair in software. A company has that pair from its birth.
func (a *CompanyAddPlan) RootFile(path string) bool {
	return path != SoftwarePairPath(a.Key.Label) && (&CompanyBirthPlan{Keys: []CompanyKeyPlan{a.Key}}).RootFile(path)
}

// SetFile reports whether the run writes a file of the name, below the folder of its trust set.
func (a *CompanyAddPlan) SetFile(name string) bool { return slices.Contains(a.SetFiles(), name) }

// companyAddPlan checks the plan of an added root key.
func (c checker) companyAddPlan(data []byte, p *Plan) error {
	const at = memberCompanyAdd + "."
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	a := p.CompanyAdd
	if a == nil {
		return c.missing(memberCompanyAdd)
	}
	label, ok := CompanyAddLabel(p.Applies)
	if !ok || a.Key.Label != label {
		return bad("applies", "a plan with %s applies the one change %s of its key, and no other", memberCompanyAdd, ChangeAddCompanyKey)
	}
	if p.TrustSequence == nil {
		return c.missing("trust_sequence")
	}
	if err := c.refuseMembers(data, "is absent in the plan of an added root key", "root", "requests", "adoption", "bindings", "card_setup",
		"encryption_key", "card_load", "card_adoption", "card_secrets_answer", "main_key_birth", "company_birth", "cloud_birth", "card_revocation", "renewal", "intermediate",
		"subkey_changes", memberCompanyRetire); err != nil {
		return err
	}
	if n, ok := setNumber(a.PreviousSet); !ok || n >= *p.TrustSequence {
		return bad(at+"previous_set", "is not trust/<n>-<8> with a number below trust_sequence")
	}
	for _, err := range []error{
		c.digest("last_record_sha256", p.LastRecordSHA256, true),
		c.time("ceremony_time", p.CeremonyTime, true),
		c.time(at+"ends", a.Ends, true),
		c.time(at+"vouch_ends", a.VouchEnds, true),
		c.time(at+"crl_ends", a.CRLEnds, true),
	} {
		if err != nil {
			return err
		}
	}
	if a.CertificateOnly {
		if err := c.certificateHalf(memberCompanyAdd, "key", a.ReleaseAddress, a.Reasons, a.Key); err != nil {
			return err
		}
	}
	switch {
	case a.Name == "":
		return c.missing(at + "name")
	case a.ReleaseAddress == "" && !a.CertificateOnly:
		return c.missing(at + "release_address")
	case a.Store != StorePIV:
		return bad(at+"store", "is not piv: this version makes a new root key on a card only")
	case !slices.Equal(a.Reasons, companyReasons) && !a.CertificateOnly:
		return bad(at+"reasons", "is not compromised and superseded")
	case !certificateSerial(a.CrossSerial) || a.CrossSerial == a.Key.CertificateSerial:
		return bad(at+"cross_serial", "is not a serial of 1 to 40 lower-case hexadecimal digits without leading zeros, other than that of the new root certificate")
	case len(a.Writes) == 0:
		return c.missing(at + "writes")
	case len(a.OutsideFiles) == 0:
		return c.missing(at + "outside_files")
	}
	if err := c.companyKey(at+"key.", a.Key, a.CertificateOnly); err != nil {
		return err
	}
	if err := c.companyAddSigners(at+"signers", a); err != nil {
		return err
	}
	return c.companyAddOverlap(at, p)
}

// companyAddSigners holds the signers of an added root key: every key once, on a card of its own, and not the new key.
func (c checker) companyAddSigners(at string, a *CompanyAddPlan) error {
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	if len(a.Signers) == 0 {
		return c.missing(at)
	}
	cards, serials := []string{a.Key.Card}, []string{a.Key.Serial}
	for i, s := range a.Signers {
		for _, err := range []error{
			c.label(at+".label", s.Label),
			c.digest(at+".x509", s.X509, true),
		} {
			if err != nil {
				return err
			}
		}
		first := companyFirstRowOf(a.CertificateOnly)
		switch {
		case a.CertificateOnly && s.OpenPGP != "":
			return bad(at+".openpgp", "is absent in the plan of a certificate root: it is of a GPG release key")
		case !a.CertificateOnly && !isHex(s.OpenPGP, 40):
			return bad(at+".openpgp", "is not an OpenPGP fingerprint of 40 lower-case hexadecimal characters")
		case s.Label == a.Key.Label || i > 0 && s.Label <= a.Signers[i-1].Label:
			return bad(at, "are not the root keys of the company in label order, each once and without the new key")
		case s.Store != StorePIV:
			return bad(at+".store", "is not piv")
		case wanted.ValidName(s.Card) != nil:
			return bad(at+".card", "is not the name of a card file")
		case !companySerial(s.CardSerial):
			return bad(at+".card_serial", "is not a serial of 1 to %d digits without leading zeros, other than 0", wanted.MaxSerialDigits)
		case s.Row < first || s.Row > lastKeyRow:
			return bad(at+".row", "is not a row from %d to %d: row 2 is that of an adoption", first, lastKeyRow)
		case slices.Contains(cards, s.Card) || slices.Contains(serials, s.CardSerial):
			// The new key gets a card of its own, so no card that holds a root key is changed by its birth.
			return bad(at, "name one card for two root keys")
		}
		cards, serials = append(cards, s.Card), append(serials, s.CardSerial)
	}
	if !a.signs(a.VouchedBy) {
		return bad(memberCompanyAdd+".vouched_by", "is not the label of one of the signers")
	}
	return nil
}

func (a *CompanyAddPlan) signs(label string) bool {
	return slices.ContainsFunc(a.Signers, func(s CompanyAddSigner) bool { return s.Label == label })
}

// companyAddOverlap holds the key that is replaced and the day that the holder wants for the end of the overlap.
func (c checker) companyAddOverlap(at string, p *Plan) error {
	a := p.CompanyAdd
	switch {
	case (a.Replaces == "") != (a.OverlapUntil == ""):
		return formatError(c.what, at+"overlap_until", "stands with replaces, both or neither")
	case a.Replaces == "":
		return nil
	case !a.signs(a.Replaces):
		return formatError(c.what, at+"replaces", "is not the label of one of the signers")
	}
	if err := c.day(at+"overlap_until", a.OverlapUntil); err != nil {
		return err
	}
	// Two days of this form are in the order of their texts.
	if a.OverlapUntil <= p.CeremonyTime[:len(time.DateOnly)] {
		return formatError(c.what, at+"overlap_until", "is not after the day of the ceremony")
	}
	return nil
}

// day is a day of the form YYYY-MM-DD.
func (c checker) day(member, s string) error {
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return formatError(c.what, member, "is not a day of the form YYYY-MM-DD")
	}
	return nil
}

// AddedKeyVoucher is the label of the key that vouches for the added key label in the record, as the names of the listed
// files say it, and false when the record does not list the files of the trust set of such a ceremony: those of every
// set, the vouches for the new key by one other key and the CRL of that key, and beside them only CRLs and vouches
// of the keys that were there, which are carried on from the set before. The new key has vouched for none and has no CRL.
// A certificate root has no certification of a primary among them.
func AddedKeyVoucher(r *Record, label string) (by string, ok bool) {
	extras := r.SetExtras()
	for _, name := range extras {
		of, from, vouch := VouchLabels(name)
		switch {
		case name == CRLFile(label) || vouch && from == label || vouch && of == label && by != "" && by != from:
			return "", false
		case vouch && !slices.Contains(CompanyVouches(of, from, r.CertificateOnly), name):
			return "", false
		case vouch && of == label:
			by = from
		}
	}
	for _, name := range append(CompanyVouches(label, by, r.CertificateOnly), CRLFile(by)) {
		if !slices.Contains(extras, name) {
			return "", false
		}
	}
	if !companySetListed(r, extras...) {
		return "", false
	}
	return by, true
}

// companyAddRecord holds a record with the change of an added root key to its form.
func (c checker) companyAddRecord(data []byte, r *Record) error {
	if !holdsChange(r.Applied, ChangeAddCompanyKey) {
		return nil
	}
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	label, ok := CompanyAddLabel(r.Applied)
	if !ok || r.Command != CommandApply || r.Outcome != OutcomeCompleted {
		return bad("applied", "an added root key is the one change %s, in a record of an apply that was completed", ChangeAddCompanyKey)
	}
	var roots []string
	for _, a := range r.Artifacts {
		if path.Base(a.Path) == RootJSONFile && strings.HasPrefix(a.Path, "roots/") {
			roots = append(roots, a.Path)
		}
	}
	_, set := AddedKeyVoucher(r, label)
	switch {
	case !slices.Equal(roots, []string{"roots/" + label + "/" + RootJSONFile}):
		return bad("artifacts", "an added root key lists its own root.json and no other")
	case halfRecovery(r.Artifacts, label):
		return bad("artifacts", "lists one of recovery.pub.pem and recovery-pair.json of a label without the other")
	case lists(r.Artifacts, SoftwarePairPath(label)):
		return bad("artifacts", "lists a pair in software, which only the birth of a company's root makes")
	case r.TrustSequence < 2:
		return bad("trust_sequence", "of an added root key is at least 2: it follows a trust set")
	case r.BirthsSHA256 == "":
		return c.missing("births_sha256")
	case r.SignaturesSHA256 == "":
		return c.missing("signatures_sha256")
	case !set:
		return bad("artifacts", "lists the files of one trust set with the vouches for the new key and the CRL of the key that made them, of the number that trust_sequence says, and no other file under trust/")
	case !companyRevoked(r, []string{label}):
		material := "the two revocations and the removal authorisation"
		if r.CertificateOnly {
			material = "the removal authorisation alone"
		}
		return bad("revocations", "are not %s of the new key", material)
	}
	return c.refuseMembers(data, "is absent in the record of an added root key",
		"root", "requests", "card_adoption", "card_secrets_answer", "revokes")
}
