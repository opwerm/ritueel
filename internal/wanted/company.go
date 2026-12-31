package wanted

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The keys of a company root that is born on root cards (record 0003, rule 31). They are written once, in
// ritueel.yaml, and hold for every root of the bundle.

// The members of ritueel.yaml that ask for the keys of a company root.
const (
	settingsRootKeys       = "root_keys"
	settingsBackupRecovery = "backup_recovery"
	settingsSoftwarePair   = "software_recovery_pair"
	settingsCertificate    = "certificate_only"
)

// companyKeys is the number of keys that are born at the first birth of a company root, each on a card of its own.
// maxCompanyKeys is the number while a key that was added and the key that it replaces both stand (record 0007, rule 3).
const (
	companyKeys    = 2
	maxCompanyKeys = 3
)

var (
	// companySettingsMembers is the table of the members of ritueel.yaml.
	companySettingsMembers = append(slices.Clone(settingsMembers),
		member{name: settingsRootKeys},
		member{name: settingsBackupRecovery},
		member{name: settingsSoftwarePair},
		member{name: settingsCertificate},
		member{name: settingsSigningKeys},
	)
	companyKeyMembers = []member{
		{name: "label", required: true},
		{name: keyCard, required: true},
		{name: keyReplaces},
		{name: keyOverlapUntil},
		{name: keyRetireOn},
		{name: keyRetireReason},
	}
	// personKeyMembers are the members of a person's key that a key of a company does not have.
	personKeyMembers = []string{"fingerprint", "valid_until", "role", keyUserIDs}
)

// CompanyKey is one entry of root_keys in ritueel.yaml: a label and the card that the keys of this label are born
// on. It has no reference inside it, so a copy is a whole copy.
type CompanyKey struct {
	// Label is one letter, A to Z, that no other entry uses.
	Label string
	// Card is the name of the card file of the card. It is empty for a key in AWS KMS.
	Card string
	// Store is [StoreAWSKMS] for a key in AWS KMS, and empty for a key on a card.
	Store string
	// Replaces is the label of the entry that this key is to replace, and OverlapUntil the day, in UTC, on which the
	// holder wants that done (record 0007, rules 3 and 5). They stand together. A key that replaces none has neither.
	Replaces     string
	OverlapUntil Date
	// RetireOn is the day, in UTC, after which this key itself is to end, and RetireReason why (record 0007, rule 5). They
	// stand together: for an end before the day of the overlap, or for a key that no other one replaces.
	RetireOn     Date
	RetireReason string

	line int
}

// RootKeys returns a copy of the entries of root_keys, in the order written. It is empty when the member is not
// there, and for a personal bundle.
func (s *Settings) RootKeys() []CompanyKey {
	if s == nil {
		return nil
	}
	return slices.Clone(s.rootKeys)
}

// BackupRecovery reports whether backup_recovery is true: each card of root_keys then gets a backup-recovery key too.
func (s *Settings) BackupRecovery() bool { return s != nil && s.backupRecovery }

// CertificateOnly reports whether certificate_only is true: the root is a certificate root, and no GPG release key is
// born with it (record 0019, rules 1 to 3). Only this member says so. A bundle that lost its OpenPGP root file is
// refused.
func (s *Settings) CertificateOnly() bool { return s != nil && s.certificateOnly }

// takeCertificateOnly reads certificate_only of a company bundle, before release_address: the address stands in the
// user ID of a GPG key only.
func (s *Settings) takeCertificateOnly(top *mapping) (err error) {
	if !top.has(settingsCertificate) {
		return nil
	}
	if s.certificateOnly, err = top.boolean(settingsCertificate); err != nil || !s.certificateOnly {
		return err
	}
	if !top.has(settingsRootKeys) {
		return top.fail(settingsCertificate, settingsCertificate+" needs "+settingsRootKeys+": it says which keys are born on the root cards; write "+settingsRootKeys+" or remove this member")
	}
	if top.has("release_address") {
		return top.fail("release_address", "release_address is the address of a GPG release key, and "+settingsCertificate+": true asks for a root without one: remove one of the two")
	}
	return nil
}

// SoftwarePair is software_recovery_pair: the label of a recovery pair in software that was made before the root, which
// the birth takes over. It is empty when the member is not there, and the birth then makes the pair.
func (s *Settings) SoftwarePair() string {
	if s == nil {
		return ""
	}
	return s.softwarePair
}

// takeSoftwarePair reads software_recovery_pair, after backup_recovery.
func (s *Settings) takeSoftwarePair(top *mapping) error {
	if !top.has(settingsSoftwarePair) {
		return nil
	}
	label, err := top.str(settingsSoftwarePair)
	if err != nil {
		return err
	}
	if !isPairLabel(label) {
		return top.fail(settingsSoftwarePair, settingsSoftwarePair+" is the label of a recovery pair in software, 52 characters of a to z and 2 to 7, as ritueel check recovery-pair prints it")
	}
	if !s.backupRecovery {
		return top.fail(settingsSoftwarePair, settingsSoftwarePair+" needs "+settingsBackupRecovery+": true: the pair in software is part of the backup recovery; write it or remove this member")
	}
	s.softwarePair = label
	return nil
}

// isPairLabel reports whether s has the form of the label of a recovery pair (package recoverypair, which this package
// cannot import): a SHA-256 digest in lower-case base32 without padding, 52 characters. The last one holds one bit of
// the digest, so it is a or q.
func isPairLabel(s string) bool {
	return len(s) == 52 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz234567") == "" && (s[51] == 'a' || s[51] == 'q')
}

// takeCompanyKeys reads root_keys, backup_recovery and software_recovery_pair of a company bundle. A file without them
// is as before.
func (s *Settings) takeCompanyKeys(top *mapping) error {
	var err error
	if top.has(settingsRootKeys) {
		if s.rootKeys, err = top.companyKeys(); err != nil {
			return err
		}
	}
	if !top.has(settingsBackupRecovery) {
		return s.takeSoftwarePair(top)
	}
	if s.backupRecovery, err = top.boolean(settingsBackupRecovery); err != nil {
		return err
	}
	if s.backupRecovery && len(s.rootKeys) == 0 {
		return top.fail(settingsBackupRecovery, settingsBackupRecovery+" needs "+settingsRootKeys+": a backup-recovery key is born beside a root key on its card; write "+settingsRootKeys+" or remove this member")
	}
	return s.takeSoftwarePair(top)
}

// companyKeys reads root_keys: 1 to [MaxKeys] entries, no label twice. The length is checked before the first
// entry is read.
func (m *mapping) companyKeys() ([]CompanyKey, error) {
	v := m.val[settingsRootKeys]
	if v.Kind != yaml.SequenceNode || len(v.Content) == 0 || len(v.Content) > MaxKeys {
		return nil, m.fail(settingsRootKeys, fmt.Sprintf("%s is a list of 1 to %d entries, each with a label and a card", settingsRootKeys, MaxKeys))
	}
	out := make([]CompanyKey, 0, len(v.Content))
	for i, e := range v.Content {
		at := fmt.Sprintf("%s[%d]", settingsRootKeys, i+1)
		if e.Kind == yaml.MappingNode {
			for j := 0; j+1 < len(e.Content); j += 2 {
				if name := e.Content[j].Value; slices.Contains(personKeyMembers, name) {
					return nil, m.d.fail(e.Content[j], at+": the member "+name+" is a member of a person's key, and a key of a company has a label and a card, replaces and overlap_until when it replaces another key, and retire_on and retire_reason when it is to end; remove it")
				}
			}
		}
		members, cloud := companyKeyMembers, isCloudKey(e)
		if cloud {
			members = cloudKeyMembers
		}
		km, err := m.d.mappingOf(e, at, members)
		if err != nil {
			return nil, err
		}
		k := CompanyKey{line: e.Line}
		if k.Label, err = km.str("label"); err != nil {
			return nil, err
		}
		if !isKeyLabel(k.Label) {
			return nil, km.fail("label", at+".label is one letter from A to Z")
		}
		if cloud {
			if k.Store, err = km.cloudStore(at); err != nil {
				return nil, err
			}
		} else {
			if k.Card, err = km.str(keyCard); err != nil {
				return nil, err
			}
			if err := ValidName(k.Card); err != nil {
				return nil, km.fail(keyCard, at+".card is the name of a card file: "+err.Error())
			}
		}
		if slices.ContainsFunc(out, func(p CompanyKey) bool { return p.Label == k.Label }) {
			return nil, m.d.fail(e, at+".label is used twice: give each key its own label")
		}
		if err := km.companyOverlap(&k, at); err != nil {
			return nil, err
		}
		if err := km.retirement(&k.RetireOn, &k.RetireReason, at); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, m.checkCompanyOverlap(out)
}

// companyOverlap reads replaces and overlap_until of an entry of root_keys, which stand together.
func (km *mapping) companyOverlap(k *CompanyKey, at string) (err error) {
	switch {
	case !km.has(keyReplaces) && !km.has(keyOverlapUntil):
		return nil
	case !km.has(keyReplaces):
		return km.fail(keyOverlapUntil, at+".overlap_until stands only with replaces: name the key that this one replaces")
	case !km.has(keyOverlapUntil):
		return km.fail(keyReplaces, at+".replaces needs overlap_until: write the day the overlap ends, as YYYY-MM-DD; ritueel does not fill it in")
	}
	if k.Replaces, err = km.str(keyReplaces); err != nil {
		return err
	}
	day, err := km.str(keyOverlapUntil)
	if err != nil {
		return err
	}
	var why string
	if k.OverlapUntil, why = parseDate(day); why != "" {
		return km.fail(keyOverlapUntil, at+".overlap_until "+why)
	}
	return nil
}

// checkCompanyOverlap judges replaces of the entries against each other: one key at a time replaces another. The entry of
// the key that is replaced may be gone, because that key may have ended. Only the history knows that, so a later step says
// whether the key still signs.
func (m *mapping) checkCompanyOverlap(keys []CompanyKey) error {
	first := -1
	for i, k := range keys {
		if k.Replaces == "" {
			continue
		}
		at := fmt.Sprintf("%s[%d].replaces", settingsRootKeys, i+1)
		fail := func(msg string) error { return errorf(m.d.file.Path, k.line, at+msg) }
		switch {
		case !isKeyLabel(k.Replaces):
			return fail(" is one letter from A to Z: the label of the key that this one replaces")
		case k.Replaces == k.Label:
			return fail(" names the key itself: write the label of the key that this one replaces, or remove replaces and overlap_until")
		case first >= 0:
			return fail(fmt.Sprintf(": entry %d replaces a key too, and one key is replaced at a time; when the key that it names has ended, remove replaces and overlap_until there", first+1))
		}
		first = i
	}
	return nil
}

// CheckCompanyBirth judges the wanted files of a company bundle that asks for the first birth of its root on root
// cards, after each file has passed its own reader. It returns nil when ritueel.yaml has no root_keys, so nothing
// is asked of a card, and otherwise the first fault as an [*Error] that names the file. It refuses what
// [CheckCompanyRoots] refuses too.
//
// The bundle has one X.509 root and one OpenPGP root, both test roots or both not, and no other root. With
// certificate_only: true it has the X.509 root alone. root_keys
// holds two keys on two cards. Each card has a card file, is of the kind root (rehearsal for a test root), lists
// piv, declares less than every row in other_rows, and has a serial that no other card file has. It reads no card
// and no history: that this birth is the first one is the caller's check. A root in AWS KMS ([Settings.CloudRoot])
// has no card, and only its root files are judged.
func CheckCompanyBirth(s *Settings, roots []*Root, cards []*Card) error {
	return checkCompanyKeys(s, roots, cards, false)
}

// CheckCompanyKeys is [CheckCompanyBirth] for a company whose root is made: root_keys holds one key, two, or three while a
// key that is added stands beside the first ones, and one of them may replace another. The entry of a key that signs no
// more may be gone. That each key that still signs has its entry is the caller's check, because it needs the history.
func CheckCompanyKeys(s *Settings, roots []*Root, cards []*Card) error {
	return checkCompanyKeys(s, roots, cards, true)
}

func checkCompanyKeys(s *Settings, roots []*Root, cards []*Card, made bool) error {
	if !s.Valid() || s.Personal {
		return errorf(SettingsPath, 0, "the settings of a company bundle are needed to judge its root keys, and these were not made by the reader for one")
	}
	if len(s.rootKeys) == 0 {
		return nil
	}
	if err := CheckCompanyRoots(roots); err != nil {
		return err
	}
	for _, c := range cards {
		if !c.Valid() {
			return errorf(CardsDir, 0, "a card file was not made by the reader")
		}
	}
	_, cloud := s.CloudRoot()
	test, err := companyRoots(roots, s.certificateOnly, cloud)
	if err != nil || cloud {
		return err
	}
	switch n := len(s.rootKeys); {
	case !made && n != companyKeys:
		return errorf(SettingsPath, s.rootKeys[0].line, fmt.Sprintf("%s holds %d entries, and a company root is born as two keys, each on a root card of its own: write two entries", settingsRootKeys, n))
	case n > maxCompanyKeys:
		return errorf(SettingsPath, s.rootKeys[0].line, fmt.Sprintf("%s holds %d entries, and a company root has two keys, and three while one replaces another: remove an entry, first that of a key that was revoked or has ended", settingsRootKeys, n))
	}
	for i, b := range s.rootKeys {
		if !made && b.Replaces != "" {
			return errorf(SettingsPath, b.line, fmt.Sprintf("%s[%d] replaces another key, and a key of the birth replaces none: remove replaces and overlap_until", settingsRootKeys, i+1))
		}
		if !made && !b.RetireOn.IsZero() {
			return errorf(SettingsPath, b.line, fmt.Sprintf("%s[%d] has retire_on, and a key of the birth does not end yet: remove retire_on and retire_reason", settingsRootKeys, i+1))
		}
		if slices.ContainsFunc(s.rootKeys[:i], func(a CompanyKey) bool { return a.Card == b.Card }) {
			return errorf(SettingsPath, b.line, "the two keys of "+settingsRootKeys+" are on one card, "+b.Card+": each needs a root card of its own, so name a second card")
		}
	}
	for i, k := range s.rootKeys {
		why, todo := bornCardProblem(test, k.Card, "a root key of a company", cards)
		if why != "" {
			if made && !slices.ContainsFunc(cards, func(c *Card) bool { return c.Name == k.Card }) {
				todo += ". When this key was revoked or has ended, remove its entry"
			}
			return errorf(SettingsPath, k.line, fmt.Sprintf("%s[%d].card: %s; %s", settingsRootKeys, i+1, why, todo))
		}
	}
	return nil
}

// companyRoots judges the root files of a company that is born on root cards, or in AWS KMS when cloud is true, and
// reports whether they are test roots. certificateOnly is certificate_only of ritueel.yaml.
func companyRoots(roots []*Root, certificateOnly, cloud bool) (test bool, err error) {
	notBorn, together := "is not born on a root card yet", "a company root on root cards is born as X.509 and OpenPGP together"
	if cloud {
		notBorn, together = "is not made in AWS KMS", "a company root in AWS KMS is made as X.509 and OpenPGP together"
	}
	var x509, openpgp *Root
	for _, r := range roots {
		var same **Root
		switch r.Kind {
		case RootX509:
			same = &x509
		case RootOpenPGP:
			same = &openpgp
		default:
			return false, errorf(r.File.Path, 0, "a root of the kind "+string(r.Kind)+" "+notBorn+", and "+SettingsPath+" asks for "+settingsRootKeys+": delete this file")
		}
		if *same != nil {
			return false, errorf(r.File.Path, 0, "this is the second root file of the kind "+string(r.Kind)+", and a company has one root of each kind: delete one")
		}
		*same = r
	}
	if certificateOnly {
		switch {
		case openpgp != nil:
			return false, errorf(openpgp.File.Path, 0, "this file asks for a GPG release key, and "+SettingsPath+" has "+settingsCertificate+": true: delete this file or remove that member")
		case x509 == nil:
			return false, errorf(RootsDir, 0, "there is no root file of the kind "+string(RootX509)+", and "+SettingsPath+" asks for a certificate root: add the file")
		}
		return x509.Test, nil
	}
	for _, need := range []struct {
		root *Root
		kind RootKind
	}{{x509, RootX509}, {openpgp, RootOpenPGP}} {
		if need.root == nil {
			return false, errorf(RootsDir, 0, "there is no root file of the kind "+string(need.kind)+", and "+together+": add the file")
		}
	}
	if x509.Test != openpgp.Test {
		return false, errorf(openpgp.File.Path, 0, "one of this file and "+x509.File.Path+" is a test root (test: true) and the other is not: write test: true in both or in neither")
	}
	return x509.Test, nil
}

// FirstFreeRow returns the lowest row, from [FirstBundleRow], that the card file does not declare in other_rows:
// the row of the first keys of a bundle on the card (record 0003, rule 29). It reports false when every row is
// declared, and for a Card that no reader made. It reads no card: that the slots of the row are empty on the card
// is the check of a later step.
func (c *Card) FirstFreeRow() (int, bool) {
	if !c.Valid() {
		return 0, false
	}
	for row := FirstBundleRow; row <= LastRow; row++ {
		if !slices.Contains(c.OtherRows, row) {
			return row, true
		}
	}
	return 0, false
}
