package files

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/wanted"
)

// The birth of a company's root on two root cards (record 0003, rules 3 and 31): the ceremony that makes the keys of two
// labels on the cards, in one row of each. The attempt of such a plan
// is held by [CheckBirthAttempt], and the steps and the half-born key are those of the birth of main keys.

const (
	// ChangeMakeCompanyKey is the change of the birth of the keys of one label. Its object is the label. A plan and a
	// record of a birth hold one for each of the two labels, in the order of the labels, and no other change.
	ChangeMakeCompanyKey = "make-company-key"

	// StepProveRecoveryKey is the last step on a card with a backup recovery key: the run proves that the key agrees.
	StepProveRecoveryKey = "prove-recovery-key"
	// PurposeRecoveryProven is the purpose of the line of the journal of births that says that the recovery key was
	// proven. Its digest and place are those of the line of the key.
	PurposeRecoveryProven = "recovery-proven"

	// CompanyRowEmpty is what a plan says the row of the keys must be.
	CompanyRowEmpty = "empty"
	// CompanyManagementAnswered is what a plan says of the management key of a card: it is proven, and it comes from
	// the answer to the request for card secrets.
	CompanyManagementAnswered = "from-answer"
	// CompanyManagementSealed is what it says in its place for a card that this bundle adopted itself: the management key comes
	// from the sealed file of that adoption (record 0019, rule 3). It is of a certificate root only.
	CompanyManagementSealed = "from-sealed-file"
	// CompanyOTPOff is what a plan says the one-time password application of a card must be.
	CompanyOTPOff = "off"
	// CompanyPUKProven is what a plan says of the PUK of a card: the run proves it, and a wrong one costs a try.
	CompanyPUKProven = "proven"

	// companyFirstRow is the first row of a company on a card that another bundle adopted: row 2 is that of an adoption, so
	// it is that bundle's. A certificate root on a card that it adopted itself takes row 2.
	companyFirstRow = 3
	// companyRequestPrefix starts the name of the folder of the request for a card's secrets.
	companyRequestPrefix = "card-secrets-"
)

// companyReasons are the revocations that are made for each key of a company at its birth (record 0007, rule 21).
var companyReasons = []string{ReasonCompromised, ReasonSuperseded}

// CompanyBirthPlan is the member company_birth of a plan. It holds no secret.
type CompanyBirthPlan struct {
	// CertificateOnly is true for a certificate root, which has no GPG release key: [CompanyBirthPlan.CertificateOnly] says
	// what the run leaves out, and never a member that is missing. It is a member of version 2 of the plan.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	// Name and ReleaseAddress are the company's name and release address, which are signed into the certificates and
	// the keys. A certificate root has no release address. Test is true for a test root.
	Name           string `json:"name"`
	ReleaseAddress string `json:"release_address,omitempty"`
	Test           bool   `json:"test"`
	// Ends is the end of each root certificate and of each OpenPGP primary.
	Ends string `json:"ends"`
	// Keys are the two labels of the birth, in order.
	Keys []CompanyKeyPlan `json:"keys"`
	// Reasons are the reasons of the revocations that are made for each label. A certificate root has none.
	Reasons []string `json:"reasons,omitempty"`
	// Writes are the files that the run writes into the bundle; a "*" stands for what the birth gives.
	Writes []string `json:"writes"`
	// OutsideFiles are the names of the files that go to a folder apart. A plan names no folder.
	OutsideFiles []string `json:"outside_files"`
	// LeftBehind are the keys that closed births may have left on cards that the settings name no more.
	LeftBehind []LeftBehindKey `json:"left_behind,omitempty"`
}

// CompanyKeyPlan is what is born on the card of one label.
type CompanyKeyPlan struct {
	Label string `json:"label"`
	// Card is the name of the card file, Serial the serial of the card and Row the row of the keys.
	Card   string       `json:"card"`
	Serial string       `json:"serial"`
	Row    int64        `json:"row"`
	Slots  CompanySlots `json:"slots"`
	// CertificateSerial is the serial of the root certificate, in hexadecimal.
	CertificateSerial string `json:"certificate_serial"`
	// CertificateName is the common name of the root certificate, and UserID the user ID of the OpenPGP primary, which a
	// certificate root has not.
	CertificateName string `json:"certificate_name"`
	UserID          string `json:"user_id,omitempty"`
	// Rules are the PIN rule and the touch rule of each slot.
	Rules CompanySlotRules `json:"rules"`
	Needs CompanyKeyNeeds  `json:"needs"`
	// CardSteps are the steps on the card before its signatures that need the management key or a proof, in order.
	CardSteps []string `json:"card_steps"`
	// Answer is the answer with the secrets of the card, and Request the request that it answers. Both are absent for a card
	// that this bundle adopted itself.
	Answer  *FileRef `json:"answer,omitempty"`
	Request *FileRef `json:"request,omitempty"`
	// Sealed is the sealed file of the adoption of the card by this bundle, which holds its secrets. It is a member of
	// version 2 of the plan, in the plan of a certificate root only, and Answer and Request are absent beside it.
	Sealed *FileRef `json:"sealed,omitempty"`
	// HalfBorn are the keys that closed births may have left in the row, and are deleted first.
	HalfBorn *CompanyHalfBorn `json:"half_born,omitempty"`
}

// CompanySlots are the slots of the keys of one label, by purpose (a member name holds no hyphen, so the purposes are
// written with an underscore). A certificate root leaves the second out, and a bundle without backup recovery keys the
// third.
type CompanySlots struct {
	X509Root       string `json:"x509_root"`
	OpenPGPPrimary string `json:"openpgp_primary,omitempty"`
	BackupRecovery string `json:"backup_recovery,omitempty"`
}

// SlotsOfCompanyKey are the slots of the keys of one label in a row: without the slot of the OpenPGP primary for a
// certificate root, and with that of the recovery key when recovery is true. They are empty for a row that is not one of a
// bundle.
func SlotsOfCompanyKey(row int64, certificateOnly, recovery bool) (s CompanySlots) {
	slots := RootCardSlots(row)
	if slots == nil {
		return s
	}
	s.X509Root = slots[0]
	if !certificateOnly {
		s.OpenPGPPrimary = slots[1]
	}
	if recovery {
		s.BackupRecovery = slots[3]
	}
	return s
}

// CompanySlotRule is the PIN rule and the touch rule of the key of one slot.
type CompanySlotRule struct {
	PINPolicy   string `json:"pin_policy"`
	TouchPolicy string `json:"touch_policy"`
}

// CompanySlotRules are the rules of the slots of one label, by purpose.
type CompanySlotRules struct {
	X509Root       CompanySlotRule  `json:"x509_root"`
	OpenPGPPrimary *CompanySlotRule `json:"openpgp_primary,omitempty"`
	BackupRecovery *CompanySlotRule `json:"backup_recovery,omitempty"`
}

// RulesOfCompanyKey are the rules of the keys of a row of a root with both halves, as the declaration that opens a card to
// make each key has them. A row that is not one of a bundle gives empty rules.
func RulesOfCompanyKey(row int64, recovery bool) CompanySlotRules {
	return RulesOfCompanySlots(row, slotsThere(true, recovery))
}

// slotsThere says which slots a root has, for a caller that needs no more than that.
func slotsThere(openpgp, recovery bool) (s CompanySlots) {
	if openpgp {
		s.OpenPGPPrimary = "there"
	}
	if recovery {
		s.BackupRecovery = "there"
	}
	return s
}

// RulesOfCompanySlots are the rules of the keys of a row for the slots that are there.
func RulesOfCompanySlots(row int64, slots CompanySlots) CompanySlotRules {
	of := func(purpose string) CompanySlotRule {
		d, err := port.CardPurposeNamed(int(row), purpose)
		if err != nil {
			return CompanySlotRule{}
		}
		return CompanySlotRule{PINPolicy: string(d.PINPolicy), TouchPolicy: string(d.TouchPolicy)}
	}
	rules := CompanySlotRules{X509Root: of(port.PurposeX509Root)}
	if slots.OpenPGPPrimary != "" {
		r := of(port.PurposeOpenPGPPrimary)
		rules.OpenPGPPrimary = &r
	}
	if slots.BackupRecovery != "" {
		r := of(port.PurposeBackupRecovery)
		rules.BackupRecovery = &r
	}
	return rules
}

// same reports whether the two name the same rules for the same slots.
func (r CompanySlotRules) same(o CompanySlotRules) bool {
	equal := func(a, b *CompanySlotRule) bool { return a == b || a != nil && b != nil && *a == *b }
	return r.X509Root == o.X509Root && equal(r.OpenPGPPrimary, o.OpenPGPPrimary) && equal(r.BackupRecovery, o.BackupRecovery)
}

// RootFile reports whether the run of the birth writes a file at the path under roots/.
func (b *CompanyBirthPlan) RootFile(path string) bool {
	return slices.ContainsFunc(b.Keys, func(k CompanyKeyPlan) bool {
		name, ok := strings.CutPrefix(path, "roots/"+k.Label+"/")
		if !ok {
			return false
		}
		if k.Slots.BackupRecovery != "" && (path == companyRecovery(k.Label) || path == RecoveryPairPath(k.Label) ||
			path == b.SoftwarePairPath() || name == "attestation/slot-"+k.Slots.BackupRecovery+".pem") {
			return true
		}
		return name == RootJSONFile || name == "attestation/card.pem" || name == "attestation/result.json" ||
			name == "attestation/slot-"+k.Slots.X509Root+".pem" ||
			k.Slots.OpenPGPPrimary != "" && name == "attestation/slot-"+k.Slots.OpenPGPPrimary+".pem"
	})
}

// SetFile reports whether the run of the birth writes a file of the name in its trust set. That of a certificate root has
// no keyring.
func (b *CompanyBirthPlan) SetFile(name string) bool {
	return slices.Contains(CompanySetFiles(b.CertificateOnly), name)
}

// CompanySetFiles are the names of the files of a trust set of a company's root, in the order of their names.
func CompanySetFiles(certificateOnly bool) []string {
	if certificateOnly {
		return []string{"ca-bundle.pem", "root-list.json", "root-list.jws"}
	}
	return []string{"ca-bundle.pem", "keyring.gpg", "root-list.json", "root-list.jws"}
}

// CompanyHalfBorn are the half-born keys of one row, by the purpose of the slot.
type CompanyHalfBorn struct {
	X509Root       *HalfBornKey `json:"x509_root,omitempty"`
	OpenPGPPrimary *HalfBornKey `json:"openpgp_primary,omitempty"`
	BackupRecovery *HalfBornKey `json:"backup_recovery,omitempty"`
}

// keys are the keys that are there, in the order of the slots.
func (h *CompanyHalfBorn) keys() []*HalfBornKey {
	if h == nil {
		return nil
	}
	return slices.DeleteFunc([]*HalfBornKey{h.X509Root, h.OpenPGPPrimary, h.BackupRecovery}, func(k *HalfBornKey) bool { return k == nil })
}

// CompanyKeyNeeds is what the card must be before anything is changed.
type CompanyKeyNeeds struct {
	PINTries      int64  `json:"pin_tries"`
	PIN           string `json:"pin"`
	Firmware      string `json:"firmware"`
	Row           string `json:"row"`
	ManagementKey string `json:"management_key"`
	// OTP is what the one-time password application must be, and PUK what the run does with the PUK.
	OTP string `json:"otp"`
	PUK string `json:"puk"`
}

// WantedNeeds is what the card of this key must be, with the firmware that Needs names: it differs by where the secrets of
// the card come from.
func (k CompanyKeyPlan) WantedNeeds() CompanyKeyNeeds {
	n := NeedsOfCompanyKey(k.Needs.Firmware)
	if k.Sealed != nil {
		n.ManagementKey = CompanyManagementSealed
	}
	return n
}

// NeedsOfCompanyKey is what a card of a company's birth must be. minFirmware is policy.min_firmware: the firmware is
// the higher of it and that of every root card.
func NeedsOfCompanyKey(minFirmware string) CompanyKeyNeeds {
	firmware := RootCardFirmware
	if higherVersion(minFirmware, firmware) {
		firmware = minFirmware
	}
	return CompanyKeyNeeds{PINTries: MainKeyPINTries, PIN: RootCardPINNotFactory, Firmware: firmware, Row: CompanyRowEmpty,
		ManagementKey: CompanyManagementAnswered, OTP: CompanyOTPOff, PUK: CompanyPUKProven}
}

// higherVersion reports whether a and b are three numbers joined by periods and a is the higher version.
func higherVersion(a, b string) bool {
	parse := func(s string) (v []int, ok bool) {
		for _, p := range strings.Split(s, ".") {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return nil, false
			}
			v = append(v, n)
		}
		return v, len(v) == 3
	}
	x, ok := parse(a)
	y, floor := parse(b)
	return ok && floor && slices.Compare(x, y) > 0
}

// StepsOfCompanyKey are the steps on one card of a company's birth, in order: the proof of the management key, a delete
// for each half-born key, the placeholder and the key of each slot, and the proof of the recovery key. The root has both
// halves.
func StepsOfCompanyKey(deletes int, recovery bool) []string {
	return StepsOfCompanySlots(deletes, slotsThere(true, recovery))
}

// StepsOfCompanySlots are the steps of [StepsOfCompanyKey] for the slots that are there.
func StepsOfCompanySlots(deletes int, slots CompanySlots) []string {
	steps := []string{StepCheckManagementKey}
	for range deletes {
		steps = append(steps, StepDeleteHalfBorn)
	}
	keys, recovery := 1, slots.BackupRecovery != ""
	if slots.OpenPGPPrimary != "" {
		keys++
	}
	if recovery {
		keys++
	}
	for range keys {
		steps = append(steps, StepWritePlaceholder, StepMakeKey)
	}
	if recovery {
		steps = append(steps, StepProveRecoveryKey)
	}
	return steps
}

// CompanyKeyLabels reads a list that is exactly the changes of a company's birth and returns its two labels.
func CompanyKeyLabels(changes []any) (labels []string, ok bool) {
	if len(changes) != 2 {
		return nil, false
	}
	for _, c := range changes {
		object, ok := oneChange([]any{c}, ChangeMakeCompanyKey)
		if !ok || (checker{}).label("applies", object) != nil {
			return nil, false
		}
		labels = append(labels, object)
	}
	return labels, labels[0] < labels[1]
}

// companyPlan checks the plan of a company's birth.
func (c checker) companyPlan(data []byte, p *Plan) error {
	b := p.CompanyBirth
	if b == nil {
		return c.missing("company_birth")
	}
	labels, ok := CompanyKeyLabels(p.Applies)
	if !ok || !slices.EqualFunc(b.Keys, labels, func(k CompanyKeyPlan, label string) bool { return k.Label == label }) {
		return formatError(c.what, "applies", "a plan with company_birth applies the change %s of each of its two labels, in order, and no other", ChangeMakeCompanyKey)
	}
	if p.TrustSequence == nil || *p.TrustSequence < 1 {
		return c.missing("trust_sequence")
	}
	if *p.TrustSequence > 1 && p.LastRecordSHA256 == "" {
		return c.missing("last_record_sha256")
	}
	if err := c.refuseMembers(data, "is absent in the plan of a company's birth", "root", "root_reason", "requests", "adoption", "bindings",
		"card_setup", "encryption_key", "card_load", "card_adoption", "card_secrets_answer", "main_key_birth"); err != nil {
		return err
	}
	if b.CertificateOnly {
		if err := c.certificateBirth(b); err != nil {
			return err
		}
	}
	switch {
	case b.Name == "":
		return c.missing("company_birth.name")
	case b.ReleaseAddress == "" && !b.CertificateOnly:
		return c.missing("company_birth.release_address")
	}
	if err := c.time("company_birth.ends", b.Ends, true); err != nil {
		return err
	}
	if !slices.Equal(b.Reasons, b.RevocationReasons()) {
		return formatError(c.what, "company_birth.reasons", "is not compromised and superseded")
	}
	for _, k := range b.Keys {
		if err := c.companyKey("company_birth.keys.", k, b.CertificateOnly); err != nil {
			return err
		}
	}
	a, z := b.Keys[0], b.Keys[1]
	switch {
	case a.Card == z.Card || a.Serial == z.Serial:
		return formatError(c.what, "company_birth.keys", "names one card for both labels")
	case a.Row != z.Row:
		return formatError(c.what, "company_birth.keys", "has two rows: at the first birth both cards take one row")
	case a.Needs != z.Needs:
		return formatError(c.what, "company_birth.keys", "asks two different things of the two cards")
	case a.CertificateSerial == z.CertificateSerial:
		return formatError(c.what, "company_birth.keys", "gives the two certificates one serial")
	case (a.Slots.BackupRecovery == "") != (z.Slots.BackupRecovery == ""):
		return formatError(c.what, "company_birth.keys", "has a recovery key for one label and none for the other")
	}
	return nil
}

// companySerial reports whether s is the serial of a card as a company's files write it: its digits with no leading
// zero, other than 0.
func companySerial(s string) bool { return s != "" && s != "0" && wanted.SerialKey(s) == s }

// whyCertificateSerial is the fault of a certificate_serial.
const whyCertificateSerial = "is not a serial of 1 to 40 lower-case hexadecimal digits without leading zeros"

// certificateSerial reports whether s is the serial of a certificate as a plan writes it: 1 to 40 lower-case hexadecimal digits, no zero first.
func certificateSerial(s string) bool {
	return s != "" && len(s) <= 40 && s[0] != '0' && strings.Trim(s, "0123456789abcdef") == ""
}

// companyKey checks what a plan says of one label. at is the place of its members in the plan, with a period at the end, and
// certificateOnly is that of the plan.
func (c checker) companyKey(at string, k CompanyKeyPlan, certificateOnly bool) error {
	switch {
	case wanted.ValidName(k.Card) != nil:
		return formatError(c.what, at+"card", "is not the name of a card file")
	case !companySerial(k.Serial):
		return formatError(c.what, at+"serial", "is not a serial of 1 to %d digits without leading zeros, other than 0", wanted.MaxSerialDigits)
	case k.Sealed != nil && !certificateOnly:
		return formatError(c.what, at+"sealed", "is in the plan of a certificate root only")
	case k.Sealed != nil && k.Row != wanted.FirstBundleRow:
		return formatError(c.what, at+"row", "is not %d, the row of the bundle that adopted the card", wanted.FirstBundleRow)
	case k.Sealed == nil && (k.Row < companyFirstRow || k.Row > lastKeyRow):
		return formatError(c.what, at+"row", "is not a row from %d to %d: row 2 is that of an adoption", companyFirstRow, lastKeyRow)
	}
	switch {
	case k.Slots != SlotsOfCompanyKey(k.Row, certificateOnly, k.Slots.BackupRecovery != ""):
		return formatError(c.what, at+"slots", "are not the slots of the row for these purposes")
	case !certificateSerial(k.CertificateSerial):
		return formatError(c.what, at+"certificate_serial", whyCertificateSerial)
	case k.CertificateName == "":
		return c.missing(at + "certificate_name")
	case k.UserID == "" && !certificateOnly:
		return c.missing(at + "user_id")
	case !k.Rules.same(RulesOfCompanySlots(k.Row, k.Slots)):
		return formatError(c.what, at+"rules", "are not the PIN and touch rules of the keys of these slots")
	case k.Needs != k.WantedNeeds():
		return formatError(c.what, at+"needs", "is not what a card of a company's birth needs")
	case !slices.Equal(k.CardSteps, StepsOfCompanySlots(len(k.HalfBorn.keys()), k.Slots)):
		return formatError(c.what, at+"card_steps", "are not the steps of these keys")
	}
	for _, h := range k.HalfBorn.keys() {
		for _, err := range []error{
			c.name(at+"half_born.ceremony", h.Ceremony, true),
			c.label(at+"half_born.label", h.Label),
			c.digest(at+"half_born.public_key_sha256", h.PublicKeySHA256, false),
		} {
			if err != nil {
				return err
			}
		}
	}
	return c.companySecrets(at, k)
}

// companySecrets checks where the secrets of the card of a key come from: the answer to a request for them, or the sealed
// file of the adoption of the card by this bundle, and never both. at is the prefix of the key's members, as in companyKey.
func (c checker) companySecrets(at string, k CompanyKeyPlan) error {
	if s := k.Sealed; s != nil {
		switch {
		case k.Answer != nil || k.Request != nil:
			return formatError(c.what, at+"sealed", "stands beside answer or request")
		case !SealedCardFits(*s, k.Card):
			return formatError(c.what, at+"sealed", "is not a sealed file of the card")
		}
		return c.digest(at+"sealed.sha256", s.SHA256, true)
	}
	request, answer, err := CardSecretsRequestPaths(companyRequestPrefix + k.Card)
	if err != nil || k.Request == nil || k.Answer == nil || k.Request.Path != request || k.Answer.Path != answer {
		return formatError(c.what, at+"answer", "and request are not the files of the request for the secrets of the card")
	}
	if err := c.digest(at+"answer.sha256", k.Answer.SHA256, true); err != nil {
		return err
	}
	return c.digest(at+"request.sha256", k.Request.SHA256, true)
}

// companyRecovery is the public file of the recovery key of a label.
func companyRecovery(label string) string { return "roots/" + label + "/recovery.pub.pem" }

// RecoveryPairPath is the file with both public halves of the recovery pair of a label.
func RecoveryPairPath(label string) string { return "roots/" + label + "/recovery-pair.json" }

// SoftwarePairFile is the name of the file of the backup recovery pair in software, in the folder outside the bundle.
const SoftwarePairFile = "recovery-software.age"

// TakesSoftwarePair reports whether the birth takes over a pair in software that was made before: it has recovery keys
// and its outside_files do not name [SoftwarePairFile], because the run writes none. No member of the plan says it
// besides that, and the digest of ritueel.yaml in wanted binds the label of the pair.
func (b *CompanyBirthPlan) TakesSoftwarePair() bool {
	return slices.ContainsFunc(b.Keys, func(k CompanyKeyPlan) bool { return k.Slots.BackupRecovery != "" }) &&
		!slices.Contains(b.OutsideFiles, SoftwarePairFile)
}

// SoftwarePublicFile is the name of the file with both public halves of a pair in software.
const SoftwarePublicFile = "recovery-software-pair.json"

// SoftwarePairPath is the file with both public halves of the pair in software of a birth, which stands under the
// first label of the plan.
func SoftwarePairPath(first string) string { return "roots/" + first + "/" + SoftwarePublicFile }

// SoftwarePairPath is [SoftwarePairPath] for the first label of the plan.
func (b *CompanyBirthPlan) SoftwarePairPath() string { return SoftwarePairPath(b.Keys[0].Label) }

// halfRecovery reports whether the list has one of the two files of the recovery key of a label without the other.
func halfRecovery(artifacts []FileRef, label string) bool {
	return lists(artifacts, companyRecovery(label)) != lists(artifacts, RecoveryPairPath(label))
}

func lists(artifacts []FileRef, path string) bool {
	return slices.ContainsFunc(artifacts, func(a FileRef) bool { return a.Path == path })
}

// companyRecord holds a record with the change of a company's birth to its form.
func (c checker) companyRecord(data []byte, r *Record) error {
	if !r.CertificateOnly {
		if err := c.refuseMembers(data, whyCertificateOnly, certificateOnlyMember); err != nil {
			return err
		}
	}
	if !holdsChange(r.Applied, ChangeMakeCompanyKey) {
		if r.CertificateOnly && (holdsChange(r.Applied, ChangeAddCompanyKey) || holdsChange(r.Applied, ChangeRetireCompanyKey)) {
			return nil // companyAddRecord and companyRetireRecord hold it
		}
		if r.CertificateOnly && !r.RevokesCompanyKey() && !holdsChange(r.Applied, ChangeMakeCloudKey) {
			return formatError(c.what, certificateOnlyMember, "is only in the record of a company's birth, of an added key, of a key that ends and of a revoked key of its root")
		}
		if r.CertificateOnly { // companyRevokeRecord refused a value, and an empty one is not taken for a member that is absent
			for _, m := range [][2]string{{"root", "openpgp"}, {"revokes", "fingerprint"}, {"revokes", "revocation_sha256"}} {
				if holdsMember(data, m[0], m[1]) {
					return formatError(c.what, m[0]+"."+m[1], whyNoGPGHalf)
				}
			}
		}
		return nil
	}
	labels, ok := CompanyKeyLabels(r.Applied)
	if !ok || r.Command != CommandApply || r.Outcome != OutcomeCompleted {
		return formatError(c.what, "applied", "a company's birth is the change %s of two labels, in order, in a record of an apply that was completed", ChangeMakeCompanyKey)
	}
	var roots []string
	for _, a := range r.Artifacts {
		if parts := strings.Split(a.Path, "/"); len(parts) == 3 && parts[0] == "roots" && parts[2] == RootJSONFile {
			roots = append(roots, parts[1])
		}
	}
	slices.Sort(roots)
	count, material := "four", "the two revocations and the removal authorisation"
	if r.CertificateOnly {
		count, material = "three", "the removal authorisation"
	}
	switch {
	case !slices.Equal(roots, labels):
		return formatError(c.what, "artifacts", "a company's birth lists the root.json of each of its labels and no other root.json")
	case lists(r.Artifacts, companyRecovery(labels[0])) != lists(r.Artifacts, companyRecovery(labels[1])):
		return formatError(c.what, "artifacts", "lists the recovery file of one label and not that of the other")
	case halfRecovery(r.Artifacts, labels[0]) || halfRecovery(r.Artifacts, labels[1]):
		return formatError(c.what, "artifacts", "lists one of recovery.pub.pem and recovery-pair.json of a label without the other")
	case r.TrustSequence < 1:
		return c.missing("trust_sequence")
	case r.BirthsSHA256 == "":
		return c.missing("births_sha256")
	case r.SignaturesSHA256 == "":
		return c.missing("signatures_sha256")
	case !companySetListed(r):
		return formatError(c.what, "artifacts", "lists the %s files of one trust set, of the number that trust_sequence says, and no other file under trust/", count)
	case !companyRevoked(r, labels):
		return formatError(c.what, "revocations", "are not %s of each of the two labels", material)
	case lists(r.Artifacts, SoftwarePairPath(labels[0])) != lists(r.Artifacts, companyRecovery(labels[0])) ||
		lists(r.Artifacts, SoftwarePairPath(labels[1])):
		return formatError(c.what, "artifacts", "lists the public halves of the pair in software under the first label exactly when it lists the recovery keys, "+
			"and under no other label")
	}
	return c.refuseMembers(data, "is absent in the record of a company's birth",
		"root", "root_reason", "requests", "card_adoption", "card_secrets_answer", "overlap_until")
}

// companySetListed reports whether the files under trust/ that the record lists are those of one trust set of a
// company, in a folder of the number that the record says: the files of every set, and the files more.
func companySetListed(r *Record, more ...string) bool {
	return listsSet(r, append(CompanySetFiles(r.CertificateOnly), more...))
}

// listsSet is [companySetListed] for a trust set of the files with these names.
func listsSet(r *Record, names []string) bool {
	var listed []string
	for _, a := range r.Artifacts {
		if strings.HasPrefix(a.Path, "trust/") {
			listed = append(listed, a.Path)
		}
	}
	if len(listed) == 0 {
		return false
	}
	slices.Sort(listed)
	names = slices.Sorted(slices.Values(names))
	dir := path.Dir(listed[0])
	n, ok := setNumber(dir)
	return ok && n == r.TrustSequence && slices.EqualFunc(listed, names, func(at, name string) bool { return at == dir+"/"+name })
}

// companyRevoked reports whether the record holds, for each of the labels, both revocations and the removal authorisation, and
// nothing else: for a certificate root the removal authorisation alone. The reader of the list refused a label and a reason
// that stand twice.
func companyRevoked(r *Record, labels []string) bool {
	list, reasons := r.Revocations, []string{KindRootRemoval}
	if !r.CertificateOnly {
		reasons = append(reasons, companyReasons...)
	}
	for _, label := range labels {
		for _, reason := range reasons {
			if !slices.ContainsFunc(list, func(e RevocationEntry) bool { return e.Label == label && e.Reason == reason }) {
				return false
			}
		}
	}
	return len(list) == len(labels)*len(reasons)
}

// CheckCompanyProven holds the record of a company's birth, or of an added root key, to its plan and its journal of births. A label for which the
// plan has a recovery key has its file in the record, and in the journal the line of the key and, after it, the line
// that says that this key was proven. A label without one has neither. The two agree on whether the root is a certificate
// root, and then the journal has no OpenPGP primary. A record of another kind is not judged.
func CheckCompanyProven(p *Plan, r *Record, births []*BirthLine) error {
	labels, born := CompanyKeyLabels(r.Applied)
	label, added := CompanyAddLabel(r.Applied)
	var keys []CompanyKeyPlan
	switch {
	case added && (p == nil || p.CompanyAdd == nil):
		return formatError("ceremony record", "plan_sha256", "names a plan that is not of an added root key")
	case added:
		labels, keys = []string{label}, []CompanyKeyPlan{p.CompanyAdd.Key}
	case !born:
		return nil
	case p == nil || p.CompanyBirth == nil:
		return formatError("ceremony record", "plan_sha256", "names a plan that is not of a company's birth")
	default:
		keys = p.CompanyBirth.Keys
	}
	if planned := born && p.CompanyBirth.CertificateOnly || added && p.CompanyAdd.CertificateOnly; planned != r.CertificateOnly {
		return formatError("ceremony record", certificateOnlyMember, "does not agree with the plan: one of the two is of a certificate root and the other is not")
	}
	for _, label := range labels {
		i := slices.IndexFunc(keys, func(k CompanyKeyPlan) bool { return k.Label == label })
		if i < 0 {
			return formatError("ceremony record", "applied", "names the label %s, and the plan does not", label)
		}
		planned := keys[i].Slots.BackupRecovery != ""
		var key *BirthLine
		proven := false
		for _, l := range births {
			switch {
			case l.Label != label:
			case l.Purpose == port.PurposeOpenPGPPrimary && r.CertificateOnly:
				return formatError("ceremony record", "births_sha256", "the journal says that an OpenPGP primary of %s was made, and the root is a certificate root", label)
			case l.Purpose == port.PurposeBackupRecovery:
				key = l
			case l.Purpose == PurposeRecoveryProven:
				proven = key != nil && l.PublicKeySHA256 == key.PublicKeySHA256 && l.Place == key.Place
			}
		}
		switch listed := lists(r.Artifacts, companyRecovery(label)); {
		case !planned && (listed || key != nil || lists(r.Artifacts, RecoveryPairPath(label))):
			return formatError("ceremony record", "artifacts", "has or journals a recovery key of %s, and the plan has none", label)
		case planned && !proven:
			return formatError("ceremony record", "births_sha256", "the journal does not say that the recovery key of %s was made and then proven", label)
		case planned && !listed:
			return formatError("ceremony record", "artifacts", "does not list the recovery file of %s, and the plan has its key", label)
		}
	}
	return nil
}
