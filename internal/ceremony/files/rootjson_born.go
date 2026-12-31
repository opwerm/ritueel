package files

import (
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/wanted"
)

// A key that is born on a root card is a person's main key that the card makes (record 0008, rules 19 to 22). Its
// root.json has the store piv, an OpenPGP primary and no X.509 key, and says the card and the row of the key, the
// key that certified it and the digest of the vouch file. Its attestation files stand beside it. The first published
// key of a person who had no key before (record 0027) says no_earlier_key in place of the last two: no key certified it.
//
// A company's key on a card (record 0003, rule 3) says the card and the row too: it has the X.509 key, the OpenPGP
// primary and the removal authorisation. It has no vouching member when it was made at the birth of the company's root.
// A key that was added later has the label of the key that vouched for it and the digests of both vouch files.

// The rows of a root card that hold the keys of a bundle: row 1 is the card's own (record 0003, rule 3).
const (
	firstKeyRow = 2
	lastKeyRow  = 6
)

// bornNoEmpty are the members of a born key that are left out rather than written as an empty text.
var bornNoEmpty = []string{"vouched_by", "store_ref.serial", "store_ref.x509_arn", "store_ref.openpgp_arn", "vouches.openpgp_sha256", "vouches.x509_sha256"}

// StoreRef is the member store_ref. Of a key on a PIV card it is the card's serial and the key's row in the slot map. Of a
// root in the cloud key service it is the ARN of each key: see [RootJSON.CompanyInCloud].
type StoreRef struct {
	Serial     string `json:"serial,omitempty"`
	Row        int64  `json:"row,omitempty"`
	X509ARN    string `json:"x509_arn,omitempty"`
	OpenPGPARN string `json:"openpgp_arn,omitempty"`
}

// noARN refuses the name of a cloud key in the file of a key on a card.
func (s *StoreRef) noARN(c checker) error {
	for _, m := range []struct{ name, arn string }{{"x509_arn", s.X509ARN}, {"openpgp_arn", s.OpenPGPARN}} {
		if m.arn != "" {
			return formatError(c.what, "store_ref."+m.name, "is absent for a key that lives on a root card")
		}
	}
	return nil
}

// Vouches is the member vouches of a key that was vouched for: the digests of its vouch files as first made. A person's
// key has no X.509 half, so it has only the OpenPGP one. A key of a certificate root has no primary, so it has only the
// X.509 one.
type Vouches struct {
	OpenPGPSHA256 string `json:"openpgp_sha256,omitempty"`
	X509SHA256    string `json:"x509_sha256,omitempty"`
}

// Born reports whether the root.json is of a person's main key that is born on a root card.
func (r *RootJSON) Born() bool {
	return r != nil && (r.VouchedBy != "" || r.Vouches != nil || r.NoEarlierKey) && !r.Added()
}

// Added reports whether the root.json is of a company's key that was added beside the keys that the company had: it
// has the digest of a cross-certificate.
func (r *RootJSON) Added() bool {
	return r != nil && r.Vouches != nil && r.Vouches.X509SHA256 != ""
}

// CompanyOnCard reports whether the root.json is of a company's key that lives on a root card: it says the card, and no
// key vouched for it, or it was added later.
func (r *RootJSON) CompanyOnCard() bool {
	return r != nil && r.StoreRef != nil && r.Store != StoreAWSKMS && !r.Born()
}

// validateCompanyOnCard holds a company's key on a card to its one shape: an X.509 key with its removal
// authorisation and an OpenPGP primary, in a row of the company. A key of a certificate root has no primary, and says so.
func (r *RootJSON) validateCompanyOnCard(c checker) error {
	switch {
	case r.CertificateOnly && r.OpenPGPFingerprint != "":
		return formatError(c.what, certificateOnlyMember, "is absent for a key that has an OpenPGP primary")
	case r.Store != StorePIV:
		return formatError(c.what, "store", "is piv for a key that lives on a root card")
	case r.X509SPKISHA256 == "":
		return c.missing("x509_spki_sha256")
	case r.OpenPGPFingerprint == "" && !r.CertificateOnly:
		return c.missing("openpgp_fingerprint")
	case r.RemovalSHA256 == "":
		return c.missing("removal_sha256")
	case r.Adopted:
		return formatError(c.what, "adopted", "is absent for a key that lives on a card")
	case !companySerial(r.StoreRef.Serial):
		return formatError(c.what, "store_ref.serial", "is not a serial of 1 to %d digits without leading zeros, other than 0", wanted.MaxSerialDigits)
	case r.StoreRef.Row < companyFirstRowOf(r.CertificateOnly) || r.StoreRef.Row > lastKeyRow:
		return formatError(c.what, "store_ref.row", "is not a row from %d to %d: row 2 is that of an adoption", companyFirstRow, lastKeyRow)
	}
	if err := r.StoreRef.noARN(c); err != nil {
		return err
	}
	if !r.Added() {
		return nil
	}
	if r.CertificateOnly && r.Vouches.OpenPGPSHA256 != "" {
		return formatError(c.what, "vouches.openpgp_sha256", "is absent for a key of a certificate root, which has no OpenPGP primary")
	}
	if r.NoEarlierKey {
		return formatError(c.what, noEarlierKeyMember, "is only in the file of a person's main key")
	}
	if r.VouchedBy == "" {
		return c.missing("vouched_by")
	}
	return r.validateVouched(c)
}

// validateVouched holds the label of the key that vouched, and the digests of what it made.
func (r *RootJSON) validateVouched(c checker) error {
	if err := c.label("vouched_by", r.VouchedBy); err != nil {
		return err
	}
	if r.VouchedBy == r.Label {
		return formatError(c.what, "vouched_by", "is the label of another key: a key does not vouch for itself")
	}
	if err := c.digest("vouches.openpgp_sha256", r.Vouches.OpenPGPSHA256, !r.CertificateOnly); err != nil {
		return err
	}
	return c.digest("vouches.x509_sha256", r.Vouches.X509SHA256, false)
}

// CompanyAttestationPaths are the paths of the attestation files of a company's key on a card: the certificates of the
// slots of its X.509 key and of its OpenPGP primary (a key of a certificate root has none), that of its recovery key when
// recovery is true, the certificate of the card and what ritueel read. It is nil for another root.json.
func CompanyAttestationPaths(r *RootJSON, recovery bool) []string {
	if !r.CompanyOnCard() {
		return nil
	}
	row := RootCardSlots(r.StoreRef.Row)
	if row == nil {
		return nil
	}
	dir := "roots/" + r.Label + "/attestation/"
	out := []string{dir + "slot-" + row[0] + ".pem"}
	if !r.CertificateOnly {
		out = append(out, dir+"slot-"+row[1]+".pem")
	}
	if recovery {
		out = append(out, dir+"slot-"+row[3]+".pem")
	}
	return append(out, dir+"card.pem", dir+"result.json")
}

// CheckCompanyArtifacts refuses a company's key on a card whose record does not list each of its attestation files. The
// attestation of the recovery key is there exactly when the record lists the recovery file of the label.
func CheckCompanyArtifacts(r *RootJSON, artifacts []FileRef) error {
	if !r.CompanyOnCard() {
		return nil
	}
	if halfRecovery(artifacts, r.Label) {
		return formatError("ceremony record", "artifacts", "lists one of recovery.pub.pem and recovery-pair.json of %s without the other", r.Label)
	}
	recovery := lists(artifacts, companyRecovery(r.Label))
	for _, p := range CompanyAttestationPaths(r, recovery) {
		if !lists(artifacts, p) {
			return formatError("ceremony record", "artifacts", "does not list %s, an attestation file of a company's key on a card", p)
		}
	}
	if row := RootCardSlots(r.StoreRef.Row); !recovery && row != nil && lists(artifacts, "roots/"+r.Label+"/attestation/slot-"+row[3]+".pem") {
		return formatError("ceremony record", "artifacts", "lists the attestation of a recovery key of %s and no recovery file", r.Label)
	}
	if row := RootCardSlots(r.StoreRef.Row); r.CertificateOnly && row != nil && lists(artifacts, "roots/"+r.Label+"/attestation/slot-"+row[1]+".pem") {
		return formatError("ceremony record", "artifacts", "lists the attestation of an OpenPGP primary of %s, and its root is a certificate root", r.Label)
	}
	return nil
}

func (r *RootJSON) validateBorn(c checker) error {
	if r.ForSoftware && !r.NoEarlierKey && r.VouchedBy == "" {
		return formatError(c.what, forSoftwareMember, "is only in the file of a main key that says no_earlier_key or the key that certified it")
	}
	if r.CompanyOnCard() {
		return r.validateCompanyOnCard(c)
	}
	if r.CompanyInCloud() {
		return r.validateCompanyInCloud(c)
	}
	if r.CertificateOnly {
		return formatError(c.what, certificateOnlyMember, "is only in the file of a company's key on a card")
	}
	if r.Added() {
		return c.missing("store_ref")
	}
	if !r.Born() {
		return nil
	}
	switch {
	case r.Store != StorePIV:
		return formatError(c.what, "store", "is piv for a key that is born on a root card")
	case r.OpenPGPFingerprint == "":
		return c.missing("openpgp_fingerprint")
	case r.X509SPKISHA256 != "":
		return formatError(c.what, "x509_spki_sha256", "is absent for a main key of a person")
	case r.RemovalSHA256 != "":
		return formatError(c.what, "removal_sha256", "is absent for a main key of a person")
	case r.Adopted:
		return formatError(c.what, "adopted", "is absent for a key that is born on a card")
	case r.StoreRef == nil:
		return c.missing("store_ref")
	case wanted.SerialKey(r.StoreRef.Serial) == "":
		return formatError(c.what, "store_ref.serial", "is not a serial of 1 to %d digits", wanted.MaxSerialDigits)
	case r.StoreRef.Row < firstKeyRow || r.StoreRef.Row > lastKeyRow:
		return formatError(c.what, "store_ref.row", "is not a row from %d to %d", firstKeyRow, lastKeyRow)
	case r.NoEarlierKey && r.VouchedBy != "":
		return formatError(c.what, "vouched_by", "is absent beside no_earlier_key: no key certified the first one")
	case r.NoEarlierKey && r.Vouches != nil:
		return formatError(c.what, "vouches", "is absent beside no_earlier_key: no key certified the first one")
	case r.NoEarlierKey:
		return nil
	case r.VouchedBy == "":
		return c.missing("vouched_by")
	case r.Vouches == nil:
		return c.missing("vouches")
	}
	if err := r.StoreRef.noARN(c); err != nil {
		return err
	}
	return r.validateVouched(c)
}

// BornAttestationPaths are the paths of the attestation files of a born key (docs/reference/cards.md, "Files"):
// the certificate of the slot of its OpenPGP primary, the certificate of the card and what ritueel read. The slot
// is that of the second column of the key's row.
func BornAttestationPaths(r *RootJSON) []string {
	if !r.Born() || r.StoreRef == nil {
		return nil
	}
	dir := "roots/" + r.Label + "/attestation/"
	slot := 0x83 + 4*(r.StoreRef.Row-firstKeyRow)
	return []string{dir + fmt.Sprintf("slot-%02x.pem", slot), dir + "card.pem", dir + "result.json"}
}

// CheckBornArtifacts refuses a born key whose record does not list each of its attestation files.
func CheckBornArtifacts(r *RootJSON, artifacts []FileRef) error {
	for _, p := range BornAttestationPaths(r) {
		if !slices.ContainsFunc(artifacts, func(a FileRef) bool { return a.Path == p }) {
			return formatError("ceremony record", "artifacts", "does not list %s, an attestation file of a key that is born on a card", p)
		}
	}
	return nil
}

// companyFirstRowOf is the lowest row of a company's key: 2 for a certificate root, which may hold it on a card that it
// adopted itself.
func companyFirstRowOf(certificateOnly bool) int64 {
	if certificateOnly {
		return wanted.FirstBundleRow
	}
	return companyFirstRow
}
