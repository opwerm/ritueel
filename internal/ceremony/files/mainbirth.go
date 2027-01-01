package files

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/wanted"
)

// The birth of the new main keys of a person on root cards (record 0008, rule 19): the ceremony that makes the published key and the
// standby, or that of one new standby.

const (
	// ChangeMakeMainKey is the change of the birth of one main key on a root card. Its object is <root name>/<label>. A plan and a record of a
	// birth hold one for each key that is born, two or one, and no other change.
	ChangeMakeMainKey = "make-main-key"

	// MainKeyAlgorithm is the algorithm of a main key on a root card.
	MainKeyAlgorithm = "ECDSA P-384"
	// MainKeyPINPolicy is the PIN rule of such a key (record 0003, rule 2).
	MainKeyPINPolicy = "always"
	// MainKeyTouchPolicy is the touch rule of such a key (record 0003, rule 2).
	MainKeyTouchPolicy = "always"
	// MainKeyPINTries is the number of tries of the PIN that the card needs left.
	MainKeyPINTries = 3
	// MainKeySlotEmpty is what a plan says the slot of the key must be.
	MainKeySlotEmpty = "empty"
	// MainKeyManagementSealed is what a plan says the management key of the card must be.
	MainKeyManagementSealed = "sealed"

	// StepCheckManagementKey is the first step on a card that needs the management key, and so a touch.
	StepCheckManagementKey = "check-management-key"
	// StepWritePlaceholder is the writing of the placeholder certificate of the slot.
	StepWritePlaceholder = "write-placeholder"
	// StepMakeKey is the making of the key in the slot.
	StepMakeKey = "make-key"
	// StepDeleteHalfBorn is the delete of the key that a closed birth may have left in the slot.
	StepDeleteHalfBorn = "delete-half-born-key"

	// PurposeHalfBornDeleted is the purpose of a line of the journal of births for a key that is gone from a slot.
	PurposeHalfBornDeleted = "half-born-deleted"
)

// MainKeyBirthPlan is the member main_key_birth of a plan. It holds no secret.
type MainKeyBirthPlan struct {
	// Adopted is the adopted key, which certifies each new key. It is absent only in the birth of one standby, when the adopted key certifies
	// nothing, in the birth of a new pair, and beside NoEarlierKey.
	Adopted *MainKeyAdopted `json:"adopted,omitempty"`
	// NoEarlierKey is true in a birth of a person who had no key before the first two (record 0027): there is no adopted key and no overlap,
	// and the published key certifies the standby. It is a statement: a plan of two keys that only lacks its adopted key is refused. In the
	// birth of one standby it says why no adopted key certifies; only the record of the first two keys says it too.
	// It is a member of version 2.
	NoEarlierKey bool `json:"no_earlier_key,omitempty"`
	// ForSoftware is true when the keys are those of a key for software: each has one user ID, that of a release key,
	// which names no person. Without it the keys are a person's, whatever their user IDs look like. It stands only beside
	// NoEarlierKey. It is a member of version 2.
	ForSoftware bool `json:"for_software,omitempty"`
	// Certifier is the published key, which certifies the new standby in a birth of one key. In a birth of two keys it is the published key
	// that the new pair replaces, and it certifies both ([MainKeyBirthPlan.NewPair]). That form is one of version 2.
	Certifier *MainKeyCertifier `json:"certifier,omitempty"`
	// Keys are the published key and then the standby, or the standby alone.
	Keys []MainKeyPlan `json:"keys"`
	// OverlapUntil is the day the overlap ends, as the root file writes it. A birth of one key has none.
	OverlapUntil string `json:"overlap_until,omitempty"`
	// Reasons are the reasons of the revocations that are made for each new key.
	Reasons []string `json:"reasons"`
	// Writes are the files that the run writes into the bundle; a "*" stands for what the birth gives.
	Writes []string `json:"writes"`
	// RevocationFiles are the names of the revocation files, which go to a folder apart. A plan names no folder.
	RevocationFiles []string `json:"revocation_files"`
	// LeftBehind are the keys that closed births may have left on cards that the root file names no more. The run
	// does not delete them.
	LeftBehind []LeftBehindKey `json:"left_behind,omitempty"`
}

// LeftBehindKey is a key of a closed birth on a card that the plan does not use.
type LeftBehindKey struct {
	// Ceremony is the closed birth, and Label the label that the key had there.
	Ceremony string `json:"ceremony"`
	Label    string `json:"label"`
	Card     string `json:"card"`
	Serial   string `json:"serial"`
	Slot     string `json:"slot"`
	// PublicKeySHA256 is the digest of its public key, and absent when the key was not read.
	PublicKeySHA256 string `json:"public_key_sha256,omitempty"`
}

// MainKeyAdopted is the adopted key of a plan of a birth.
type MainKeyAdopted struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	// Ends is when the adopted key ends, and absent when it has no end.
	Ends string `json:"ends,omitempty"`
}

// MainKeyCertifier is the published key of a plan of the birth of one standby, and the root card that holds it.
type MainKeyCertifier struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	// Card is the name of the card file, Serial the serial of the card, Row and Slot where the key is on it.
	Card   string `json:"card"`
	Serial string `json:"serial"`
	Row    int64  `json:"row"`
	Slot   string `json:"slot"`
}

// MainKeyPlan is one key to be born.
type MainKeyPlan struct {
	Label string `json:"label"`
	Role  string `json:"role"`
	// Card is the name of the card file, Serial the serial of the card, Row the row that the adoption of the card recorded and Slot the slot of that
	// row for an OpenPGP primary.
	Card        string `json:"card"`
	Serial      string `json:"serial"`
	Row         int64  `json:"row"`
	Slot        string `json:"slot"`
	Algorithm   string `json:"algorithm"`
	PINPolicy   string `json:"pin_policy"`
	TouchPolicy string `json:"touch_policy"`
	// Created is the OpenPGP creation time of the key, which fixes its fingerprint, and Expires its end.
	Created string `json:"created"`
	Expires string `json:"expires"`
	// UserIDs are the texts of the user IDs, the primary one first.
	UserIDs []string     `json:"user_ids"`
	Needs   MainKeyNeeds `json:"needs"`
	// SealedFile is the sealed file of the card's PUK and management key.
	SealedFile FileRef `json:"sealed_file"`
	// CardSteps are the steps on the card before its signatures that need the management key, in order.
	CardSteps []string `json:"card_steps"`
	// HalfBorn is the key that a closed birth may have left in the slot, and is deleted first.
	HalfBorn *HalfBornKey `json:"half_born,omitempty"`
}

// HalfBornKey is what a plan says of a key that a closed birth may have left.
type HalfBornKey struct {
	// Ceremony is the closed birth, and Label the label that the key had there.
	Ceremony string `json:"ceremony"`
	Label    string `json:"label"`
	// PublicKeySHA256 is the digest of its public key, and absent when the key was not read.
	PublicKeySHA256 string `json:"public_key_sha256,omitempty"`
}

// MainKeyNeeds is what the card must be before anything is changed.
type MainKeyNeeds struct {
	PINTries      int64  `json:"pin_tries"`
	PIN           string `json:"pin"`
	Firmware      string `json:"firmware"`
	Slot          string `json:"slot"`
	ManagementKey string `json:"management_key"`
}

// NeedsOfMainKey is what the card of a key that is to be born must be.
func NeedsOfMainKey() MainKeyNeeds {
	return MainKeyNeeds{PINTries: MainKeyPINTries, PIN: RootCardPINNotFactory, Firmware: RootCardFirmware, Slot: MainKeySlotEmpty, ManagementKey: MainKeyManagementSealed}
}

// StepsOfMainKey are the steps on one card that need the management key, in order. halfBorn adds the delete of the key
// that a closed birth may have left.
func StepsOfMainKey(halfBorn bool) []string {
	if halfBorn {
		return []string{StepCheckManagementKey, StepDeleteHalfBorn, StepWritePlaceholder, StepMakeKey}
	}
	return []string{StepCheckManagementKey, StepWritePlaceholder, StepMakeKey}
}

// VouchPairs are the certifications that the birth writes as files, each as the label certified and the label that certifies it.
func (b *MainKeyBirthPlan) VouchPairs() [][2]string {
	var by []string
	if b.Certifier != nil {
		by = append(by, b.Certifier.Label)
	}
	if b.Adopted != nil {
		by = append(by, b.Adopted.Label)
	}
	var out [][2]string
	switch len(b.Keys) {
	case 1:
		for _, issuer := range by {
			out = append(out, [2]string{b.Keys[0].Label, issuer})
		}
	case 2:
		switch {
		case len(by) > 0: // the adopted key, or the published key that the pair replaces
			out = [][2]string{{b.Keys[0].Label, by[0]}, {b.Keys[1].Label, by[0]}, {b.Keys[1].Label, b.Keys[0].Label}}
		case b.NoEarlierKey:
			out = [][2]string{{b.Keys[1].Label, b.Keys[0].Label}}
		}
	}
	return out
}

// RootFile reports whether the path is one that the birth of this plan writes under roots/: of one of its labels,
// and root.json or a file of the attestation of the key in its slot.
func (b *MainKeyBirthPlan) RootFile(path string) bool {
	return slices.ContainsFunc(b.Keys, func(k MainKeyPlan) bool {
		name, ok := strings.CutPrefix(path, "roots/"+k.Label+"/")
		return ok && (name == RootJSONFile || name == "attestation/card.pem" || name == "attestation/result.json" ||
			name == "attestation/slot-"+k.Slot+".pem")
	})
}

// NewPair reports whether the birth makes a new pair of main keys that replaces the published key, which certifies both
// (record 0035).
func (b *MainKeyBirthPlan) NewPair() bool { return len(b.Keys) == 2 && b.Certifier != nil }

// copiedVouch reports whether the name is a vouch file that the set of a birth copies from the set before it: one that
// neither certifies a new key nor is made by it. Only a birth with a certifier has such a set.
func (b *MainKeyBirthPlan) copiedVouch(name string) bool {
	rest, ok := strings.CutPrefix(name, "vouches/")
	if !ok || len(b.Keys) != 1 && !b.NewPair() {
		return false
	}
	target, signer, ok := vouchLabels(rest)
	return ok && !slices.ContainsFunc(b.Keys, func(k MainKeyPlan) bool { return k.Label == target || k.Label == signer })
}

// SetFile reports whether the name, below the folder of a trust set, is one that the birth of this plan writes there: a
// certificate under a fingerprint, the vouch file of one of its pairs of keys, or, in a birth that a born key certifies,
// a vouch file that the run copies from the set before.
func (b *MainKeyBirthPlan) SetFile(name string) bool {
	pairs := b.VouchPairs()
	if len(pairs) == 0 {
		return false
	}
	// a birth that writes the keyring file of the set lists it
	if name == "keyring.gpg" {
		return slices.ContainsFunc(b.Writes, func(w string) bool { return strings.HasSuffix(w, "/"+name) })
	}
	if b.copiedVouch(name) {
		return true
	}
	for _, v := range pairs {
		if name == "vouches/openpgp-"+v[0]+"-by-"+v[1]+".pgp" {
			return true
		}
	}
	stem, ext, ok := strings.Cut(name, ".")
	return ok && (ext == "pgp" || ext == "asc") && len(stem) == 40 && strings.Trim(stem, "0123456789abcdef") == ""
}

// CheckBirthAttempt holds the attempt of a plan to the form of a birth, of main keys or of a company's root: it names
// no root. A reader of the history takes an attempt that names a root for a ceremony of another kind, so such a birth
// would be forgotten once closed.
func CheckBirthAttempt(a *Attempt, p *Plan) error {
	switch {
	case p == nil || a.Root == "":
		return nil
	case p.MainKeyBirth != nil:
		return formatError("attempt", "root", "is absent in the attempt of a birth of main keys")
	case p.CompanyBirth != nil:
		return formatError("attempt", "root", "is absent in the attempt of a company's birth")
	case p.CloudBirth != nil:
		return formatError("attempt", "root", "is absent in the attempt of the birth of a cloud root")
	case p.CompanyAdd != nil:
		return formatError("attempt", "root", "is absent in the attempt of an added root key")
	}
	return nil
}

// overlapRecord holds the member overlap_until of a record: it is a day, only in the record of a birth or of an added
// root key.
func (c checker) overlapRecord(r *Record) error {
	if r.OverlapUntil == "" {
		return nil
	}
	if !holdsChange(r.Applied, ChangeMakeMainKey) && !holdsChange(r.Applied, ChangeAddCompanyKey) {
		return formatError(c.what, "overlap_until", "is only in the record of a birth of main keys")
	}
	return c.day("overlap_until", r.OverlapUntil)
}

// noEarlierKeyMember is the member that says that a person had no key before the birth of the first two: of a record, of
// main_key_birth in a plan and of the root.json of the key to publish.
const noEarlierKeyMember = "no_earlier_key"

// forSoftwareMember is the member that says that a main key is a key for software: of a record, of main_key_birth in a
// plan and of the root.json of each of its keys.
const forSoftwareMember = "for_software"

// firstKeyRecord holds the members no_earlier_key and for_software of a record: each is true, the first only in the
// record of a birth of two main keys that starts no overlap, the second only beside the first.
func (c checker) firstKeyRecord(data []byte, r *Record) error {
	if !r.ForSoftware {
		if err := c.refuseMembers(data, "is true or absent", forSoftwareMember); err != nil {
			return err
		}
	} else if !r.NoEarlierKey {
		return formatError(c.what, forSoftwareMember, "is only beside no_earlier_key: a key for software starts with no earlier key")
	}
	if !r.NoEarlierKey {
		return c.refuseMembers(data, "is true or absent", noEarlierKeyMember)
	}
	labels, ok := MainKeyLabels(r.Applied)
	switch {
	case !ok || len(labels) != 2:
		return formatError(c.what, noEarlierKeyMember, "is only in the record of a birth of two main keys")
	case r.OverlapUntil != "":
		return formatError(c.what, "overlap_until", "is absent beside no_earlier_key: with no earlier key there is no overlap")
	}
	return nil
}

// MainKeyLabels reads a list that is exactly the changes of a birth, of one key or of two keys of one root, and returns their labels in the order
// of the list. A record does not say the role of a key: what reads the root.json of a single key holds it to be a standby.
func MainKeyLabels(changes []any) (labels []string, ok bool) {
	if len(changes) < 1 || len(changes) > 2 {
		return nil, false
	}
	root := ""
	for _, c := range changes {
		object, ok := oneChange([]any{c}, ChangeMakeMainKey)
		if !ok {
			return nil, false
		}
		name, label, ok := strings.Cut(object, "/")
		if !ok || wanted.ValidName(name) != nil || (checker{}).label("applied", label) != nil || (root != "" && name != root) || slices.Contains(labels, label) {
			return nil, false
		}
		root, labels = name, append(labels, label)
	}
	return labels, true
}

// BearsNewPair reports whether the record is that of a birth of two main keys beside older born ones (record 0035): it lists
// the root.json of both, and its trust set holds a vouch file that names neither of them, which is of an older born key and
// made by an older key. The set of the first birth holds none.
func (r *Record) BearsNewPair() bool {
	labels, ok := MainKeyLabels(r.Applied)
	if !ok || len(labels) != 2 {
		return false
	}
	roots, older := 0, false
	for _, a := range r.Artifacts {
		switch parts := strings.Split(a.Path, "/"); {
		case len(parts) == 3 && parts[0] == "roots" && parts[2] == RootJSONFile && slices.Contains(labels, parts[1]):
			roots++
		case len(parts) == 4 && parts[0] == "trust" && parts[2] == "vouches":
			target, signer, ok := vouchLabels(parts[3])
			older = older || ok && !slices.Contains(labels, target) && !slices.Contains(labels, signer)
		}
	}
	return older && roots == 2
}

// vouchLabels are the labels in the name of a vouch file, openpgp-<target>-by-<signer>.pgp.
func vouchLabels(name string) (target, signer string, ok bool) {
	rest, ok1 := strings.CutPrefix(name, "openpgp-")
	rest, ok2 := strings.CutSuffix(rest, ".pgp")
	target, signer, ok3 := strings.Cut(rest, "-by-")
	letter := func(s string) bool { return len(s) == 1 && s[0] >= 'A' && s[0] <= 'Z' }
	return target, signer, ok1 && ok2 && ok3 && letter(target) && letter(signer)
}

// birthFiles reports whether the artifacts are those that only a birth lists together: a root.json and a vouch file of a trust set.
func birthFiles(artifacts []FileRef) bool {
	var root, vouch bool
	for _, a := range artifacts {
		parts := strings.Split(a.Path, "/")
		root = root || len(parts) == 3 && parts[0] == "roots" && parts[2] == RootJSONFile
		vouch = vouch || len(parts) == 4 && parts[0] == "trust" && parts[2] == "vouches"
	}
	return root && vouch
}

// mainKeyRecord holds a record to the change of a birth and the files of one: each stands only with the other.
func (c checker) mainKeyRecord(data []byte, r *Record) error {
	if !holdsChange(r.Applied, ChangeMakeMainKey) {
		// An added root key lists both too, and [checker.companyAddRecord] holds them.
		if r.Command == CommandApply && r.Outcome == OutcomeCompleted && birthFiles(r.Artifacts) && !holdsChange(r.Applied, ChangeAddCompanyKey) {
			return formatError(c.what, "applied", "the record lists a root.json and a vouch file, which only a birth of main keys does, and applied does not say %s", ChangeMakeMainKey)
		}
		return nil
	}
	labels, ok := MainKeyLabels(r.Applied)
	if !ok || r.Command != CommandApply || r.Outcome != OutcomeCompleted {
		return formatError(c.what, "applied", "a birth of main keys is one change %s or two, of keys of one root, in a record of an apply that was completed", ChangeMakeMainKey)
	}
	if len(labels) == 1 && r.OverlapUntil != "" {
		return formatError(c.what, "overlap_until", "is absent in the record of a birth of one key")
	}
	if r.BearsNewPair() && r.OverlapUntil == "" {
		return formatError(c.what, "overlap_until", "is missing, and the birth of a new pair of main keys records the day the overlap ends")
	}
	var roots []string
	for _, a := range r.Artifacts {
		if parts := strings.Split(a.Path, "/"); len(parts) == 3 && parts[0] == "roots" && parts[2] == RootJSONFile {
			roots = append(roots, parts[1])
		}
	}
	slices.Sort(roots)
	if !birthFiles(r.Artifacts) || !slices.Equal(roots, slices.Sorted(slices.Values(labels))) {
		return formatError(c.what, "artifacts", "a birth of main keys lists the root.json of each of its keys, no other root.json, and the vouch files")
	}
	if r.TrustSequence < 1 {
		return c.missing("trust_sequence")
	}
	return c.refuseMembers(data, "is absent in the record of a birth of main keys", "root", "root_reason", "requests")
}

// mainKeyPlan checks the outline of the plan of a birth. The engine's reader of a plan holds every member of main_key_birth.
func (c checker) mainKeyPlan(data []byte, p *Plan) error {
	b := p.MainKeyBirth
	if b == nil {
		return c.missing("main_key_birth")
	}
	labels, ok := MainKeyLabels(p.Applies)
	if !ok || !slices.EqualFunc(b.Keys, labels, func(k MainKeyPlan, label string) bool { return k.Label == label }) {
		return formatError(c.what, "applies", "a plan with main_key_birth applies the change %s of each of its keys, and no other", ChangeMakeMainKey)
	}
	switch {
	case b.ForSoftware && !b.NoEarlierKey:
		return formatError(c.what, "main_key_birth."+forSoftwareMember, "is only beside no_earlier_key: a key for software starts with no earlier key")
	case b.NoEarlierKey && (b.Adopted != nil || b.OverlapUntil != ""):
		return formatError(c.what, "main_key_birth", "a birth that says no_earlier_key has no adopted key and no overlap")
	case b.NoEarlierKey && len(labels) == 2 && b.Certifier != nil:
		return formatError(c.what, "main_key_birth", "a birth of two keys that says no_earlier_key has no certifier")
	case b.NoEarlierKey && len(labels) == 2:
	case b.NewPair() && (b.Adopted != nil || b.OverlapUntil == ""):
		return formatError(c.what, "main_key_birth", "a birth of two keys that has a certifier replaces that key: it has no adopted key, and it has the day the overlap ends")
	case len(labels) == 2 && !b.NewPair() && b.Adopted == nil:
		return formatError(c.what, "main_key_birth", "a birth of two keys has the adopted key or a certifier")
	case len(labels) == 1 && b.Certifier == nil:
		return formatError(c.what, "main_key_birth", "a birth of one key has a certifier")
	case b.Adopted != nil && slices.Contains(labels, b.Adopted.Label):
		return formatError(c.what, "main_key_birth", "a new key has the label of the adopted key")
	case b.Certifier != nil && slices.Contains(labels, b.Certifier.Label):
		return formatError(c.what, "main_key_birth", "a new key has the label of the certifier")
	}
	if p.TrustSequence == nil {
		return c.missing("trust_sequence")
	}
	return c.refuseMembers(data, "is absent in the plan of a birth of main keys",
		"root", "root_reason", "births", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load", "card_adoption")
}
