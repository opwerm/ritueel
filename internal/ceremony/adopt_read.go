package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the reading of the plan of an adoption: the rules of its shape, which hold the typed values that
// the strict reader of [ReadPlanOut] fills.

// The rules of the shape of an adoption plan.
const (
	// The numbers of the signature types that a plan holds.
	sigTypeCertification = 0x13
	sigTypeDirectKey     = 0x1F
	sigTypeKeyRevocation = 0x20
	sigTypeCertRevoke    = 0x30
	// maxAdoptionUserIDs is the most user IDs of a plan: the most that a key has (openpgp.MaxForeignUserIDs)
	// and the most that a person adds (wanted.MaxActiveUserIDs, the person's own among them).
	maxAdoptionUserIDs = 32 + wanted.MaxActiveUserIDs + 1
	// maxAdoptionSubkeys is the most subkeys that the reader of a key takes.
	maxAdoptionSubkeys = 64
	// maxAdoptionSignatures bounds the list of signatures: a signature for each user ID, one direct-key
	// signature, a revocation for each retired user ID and four key revocations.
	maxAdoptionSignatures = maxAdoptionUserIDs + 1 + maxAdoptionUserIDs + 4
)

// The forms of a subkey as the plan says them.
var subkeyForms = []string{"public", "stub", "with secret"}

// The words of the revocation reasons, in the order of the profile; the first two are made for every key.
var adoptReasonWords = []string{"compromised", "superseded", "retired", "no-reason"}

// adoptPlanDoc is the plan of an adoption as a typed value: exactly the members that [MakeAdoptionPlan] writes
// and [ReadPlanOut] accepts, no others.
type adoptPlanDoc struct {
	Version       int64              `json:"version"`
	Ceremony      string             `json:"ceremony"`
	Command       string             `json:"command"`
	MadeAt        string             `json:"made_at"`
	Ritueel       *buildinfo.Program `json:"ritueel"`
	CeremonyTime  string             `json:"ceremony_time"`
	Wanted        []files.FileRef    `json:"wanted"`
	Applies       []Change           `json:"applies"`
	LeavesOut     []LeftOut          `json:"leaves_out,omitempty"`
	Root          *files.PlanRoot    `json:"root"`
	Adoption      *Adoption          `json:"adoption"`
	Signatures    []AdoptSignature   `json:"signatures"`
	TrustSequence int64              `json:"trust_sequence"`
	// LastRecordSHA256 is the end of the chain of records that the plan was made against: absent for a bundle with no record, and the digest of
	// the closing record that ends the chain for a bundle in which an attempt was closed.
	LastRecordSHA256 string `json:"last_record_sha256,omitempty"`
}

// check judges the typed plan against the shape of an adoption and returns the PlanOut without the bytes and
// the digest.
func (d *adoptPlanDoc) check() (*PlanOut, error) {
	bad := func(format string, args ...any) (*PlanOut, error) {
		return nil, fmt.Errorf("the plan is not the plan of an adoption: "+format, args...)
	}
	if d.Version != files.FormatVersion || d.Command != files.CommandApply || d.TrustSequence != firstTrustSequence {
		return bad("version, command or trust_sequence")
	}
	if d.Ritueel == nil || d.Root == nil || d.Adoption == nil {
		return bad("a member is missing")
	}
	if d.MadeAt != d.CeremonyTime {
		return bad("made_at and ceremony_time are not one instant")
	}
	if err := files.CheckTime(d.CeremonyTime); err != nil {
		return bad("ceremony_time %s", err)
	}
	t, err := time.Parse(time.RFC3339, d.CeremonyTime)
	if err != nil || t.Year() < 1 {
		return bad("ceremony_time is not a time of the years 1 to 9999")
	}
	t = t.UTC()
	if d.Ceremony != ceremonyName(t) {
		return bad("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return bad("ritueel: %v", err)
	}
	rootName, err := d.checkWanted()
	if err != nil {
		return nil, err
	}
	a := d.Adoption
	if err := a.checkHead(t); err != nil {
		return bad("adoption: %v", err)
	}
	if len(d.Applies) != 1 || d.Applies[0] != (Change{Change: changeAdopt, Object: rootName + "/" + a.Label}) {
		return bad("applies is not the adoption of the key of the root file")
	}
	// the test mark is the root file's: the check of the plan against the wanted files judges it
	if *d.Root != (files.PlanRoot{Label: a.Label, Store: storeSoftware, OpenPGP: a.Fingerprint, Test: d.Root.Test, Copyable: true}) {
		return bad("root is not the adopted key, a software key that can be copied")
	}
	primary, err := a.checkUserIDs()
	if err != nil {
		return bad("adoption: user_ids: %v", err)
	}
	if err := a.checkRest(); err != nil {
		return bad("adoption: %v", err)
	}
	if err := d.checkSignatures(primary); err != nil {
		return bad("signatures: %v", err)
	}
	if err := d.checkLeavesOut(rootName); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:            d.Ceremony,
		Time:            t,
		Program:         *d.Ritueel,
		RootName:        rootName,
		Wanted:          slices.Clone(d.Wanted),
		Applies:         slices.Clone(d.Applies),
		LeavesOut:       slices.Clone(d.LeavesOut),
		Adoption:        d.Adoption,
		AdoptSignatures: slices.Clone(d.Signatures),
	}, nil
}

// checkWanted judges the list of wanted files and returns the name of the root file: ritueel.yaml, then
// want/openpgp.yaml when the bundle has it, then want/roots/NAME.yaml, each with a digest (that is the path order).
func (d *adoptPlanDoc) checkWanted() (string, error) {
	bad := errors.New("the plan is not the plan of an adoption: wanted lists ritueel.yaml, want/openpgp.yaml when the bundle has it, and the root file, in path order")
	n := len(d.Wanted)
	if n < 2 || n > 3 || d.Wanted[0].Path != wanted.SettingsPath || (n == 3 && d.Wanted[1].Path != wanted.UserIDsPath) {
		return "", bad
	}
	name, ok := strings.CutPrefix(d.Wanted[n-1].Path, wanted.RootsDir+"/")
	if ok {
		name, ok = strings.CutSuffix(name, ".yaml")
	}
	if !ok || wanted.ValidName(name) != nil {
		return "", errors.New("the plan is not the plan of an adoption: the last wanted file is not want/roots/NAME.yaml")
	}
	return name, nil
}

// checkHead judges the members of the adoption that stand alone, against the ceremony time t.
func (a *Adoption) checkHead(t time.Time) error {
	switch {
	case !isRootLabel(a.Label):
		return errors.New("label is not one capital letter")
	case !isLowerHex(a.Fingerprint, wanted.FingerprintLen):
		return errors.New("fingerprint is not 40 lower-case hexadecimal digits")
	case !files.IsDigest(a.ExportSHA256) || !files.IsDigest(a.CertificateSHA256):
		return errors.New("export_sha256 or certificate_sha256 is not a SHA-256 digest")
	case a.Algorithm == "" || len(a.Algorithm) > 40 || !printableASCII(a.Algorithm):
		return errors.New("algorithm is empty, too long or not printable ASCII")
	}
	if err := files.CheckTime(a.Created); err != nil {
		return fmt.Errorf("created %w", err)
	}
	if err := files.CheckTime(a.ValidUntil); err != nil {
		return fmt.Errorf("valid_until %w", err)
	}
	end, err := time.Parse(time.RFC3339, a.ValidUntil)
	if err != nil {
		return errors.New("valid_until is not a time")
	}
	end = end.UTC()
	limit, err := pki.AddMonths(t, wanted.MaxValidMonths)
	switch {
	case end.Hour() != 0 || end.Minute() != 0 || end.Second() != 0:
		return errors.New("valid_until is not 00:00 UTC of a day")
	case !end.After(t):
		return errors.New("valid_until is not after the ceremony time")
	case err != nil || end.After(limit):
		return fmt.Errorf("valid_until is more than %d months after the ceremony time", wanted.MaxValidMonths)
	}
	if a.EndBefore != endNever {
		if err := files.CheckTime(a.EndBefore); err != nil {
			return fmt.Errorf("end_before %w", err)
		}
	}
	return nil
}

// checkUserIDs judges the user IDs and returns the place (from 1) of the primary one.
func (a *Adoption) checkUserIDs() (int, error) {
	n := len(a.UserIDs)
	if n < 1 || n > maxAdoptionUserIDs {
		return 0, fmt.Errorf("there are %d, and a plan has from 1 to %d", n, maxAdoptionUserIDs)
	}
	primary, adds, lastOld := 0, 0, 0
	seen := make(map[string]bool, n)
	for i, u := range a.UserIDs {
		at := fmt.Sprintf("user_ids[%d]", i+1)
		if err := u.checkText(at, seen); err != nil {
			return 0, err
		}
		seen[u.SHA256] = true
		if (u.Action == actionAdd) != (u.End == "") || (u.Action == actionAdd && u.WasPrimary) {
			return 0, fmt.Errorf("%s: a user ID that is added has no end and was not the primary, and every other one has its end", at)
		}
		if u.Uncounted < 0 || u.Uncounted > 1<<20 || (u.Action == actionAdd && u.Uncounted != 0) {
			return 0, fmt.Errorf("%s: uncounted is negative, out of range, or on a user ID that is added", at)
		}
		if u.End != "" && u.End != endNever && files.CheckTime(u.End) != nil {
			return 0, fmt.Errorf("%s: end is neither never nor a time", at)
		}
		switch u.Action {
		case actionKeep:
			lastOld = i + 1
		case actionRetire:
			lastOld = i + 1
			if !u.Named || u.Primary || u.Weak || u.Tied {
				return 0, fmt.Errorf("%s is retired and is not named by a wanted file, or is the primary, or is marked weak or tied", at)
			}
		case actionAdd:
			adds++
			if !u.Named || u.Weak || u.Tied {
				return 0, fmt.Errorf("%s is added and is not named by a wanted file, or is marked weak or tied", at)
			}
		default:
			return 0, fmt.Errorf("%s has an action that is not keep, add or retire", at)
		}
		if u.Primary {
			if primary != 0 {
				return 0, errors.New("more than one user ID is the primary")
			}
			primary = i + 1
		}
	}
	if primary == 0 {
		return 0, errors.New("no user ID is the primary")
	}
	if lastOld+adds != n {
		return 0, errors.New("a user ID that is added stands before one that is kept or retired: the added ones come last")
	}
	return primary, a.checkEnds()
}

// checkText judges the text of a user ID of a plan and its digest: exactly one of text and escaped, in the form that the program writes, a digest of the
// bytes that it shows, and a digest that no user ID before it has (seen). at names the place for the text of the refusal.
func (u AdoptUserID) checkText(at string, seen map[string]bool) error {
	switch {
	case (u.Text == "") == (u.Escaped == ""):
		return fmt.Errorf("%s has both text and escaped, or neither", at)
	case u.Text != "" && !isPlainUserID(u.Text):
		return fmt.Errorf("%s: text is not plain (printable ASCII with no double quote, no backslash, no space at either end and no two spaces in a row): it belongs in escaped", at)
	case u.Escaped != "" && !isEscapedUserID(u.Escaped):
		return fmt.Errorf("%s: escaped is not the escape of a text that is not plain (printable ASCII, no double quote, a backslash only to start \\u or \\x)", at)
	case !files.IsDigest(u.SHA256):
		return fmt.Errorf("%s: sha256 is not a SHA-256 digest", at)
	case u.Text != "" && u.SHA256 != files.Digest([]byte(u.Text)):
		return fmt.Errorf("%s: sha256 is not the digest of its text", at)
	case u.Escaped != "" && !escapeIsCanonical(u.Escaped, u.SHA256):
		return fmt.Errorf("%s: escaped is not the escape that this program writes for the bytes of a user ID that is not plain, or its sha256 is not the digest of those bytes", at)
	case seen[u.SHA256]:
		return fmt.Errorf("%s is a user ID that is listed twice", at)
	case len(u.Text) > 2048 || len(u.Escaped) > 8*2048:
		return fmt.Errorf("%s is longer than a user ID can be", at)
	}
	return nil
}

// escapeIsCanonical reports whether e is exactly the escape that [escapeUserID] writes for some user ID that is not
// plain, and the SHA-256 of that user ID's bytes is digest: the form is the one that the writer would choose for the
// bytes (and no longer than a user ID of a key can be), and the digest is of the bytes and of nothing else.
func escapeIsCanonical(e, digest string) bool {
	b, ok := unescapeUserID(e)
	return ok && len(b) <= openpgp.MaxForeignUserIDBytes && !isPlainUserID(string(b)) && escapeUserID(string(b)) == e && files.Digest(b) == digest
}

// checkEnds judges the ends that the sources of the end of the key say: each live user ID of the key and the
// direct-key signature when the key has one. The end before is the earliest of the times (or never when no source
// has one), and the sources agree exactly when every one of them says the same.
func (a *Adoption) checkEnds() error {
	if a.DirectUncounted < 0 || a.DirectUncounted > 1<<20 || (!a.DirectKey && a.DirectUncounted != 0) {
		return errors.New("direct_uncounted is negative, out of range, or there with no direct-key signature")
	}
	if a.DirectKey != (a.DirectEnd != "") || (a.DirectEnd != "" && a.DirectEnd != endNever && files.CheckTime(a.DirectEnd) != nil) {
		return errors.New("direct_end is there exactly when direct_key is true, and is a time or never")
	}
	var ends []string
	for _, u := range a.UserIDs {
		if u.End != "" {
			ends = append(ends, u.End)
		}
	}
	if a.DirectKey {
		ends = append(ends, a.DirectEnd)
	}
	earliest, agree := endNever, true
	for _, e := range ends {
		if e != ends[0] {
			agree = false
		}
		if e != endNever && (earliest == endNever || e < earliest) {
			earliest = e
		}
	}
	if agree != a.EndSourcesAgree || earliest != a.EndBefore {
		return errors.New("end_before and end_sources_agree are not what the ends of the user IDs and of the direct-key signature say")
	}
	return nil
}

// checkRest judges the reasons, the subkeys, the counts and the names of the files of the adoption.
func (a *Adoption) checkRest() error {
	if len(a.Reasons) < 2 || len(a.Reasons) > len(adoptReasonWords) || a.Reasons[0] != adoptReasonWords[0] || a.Reasons[1] != adoptReasonWords[1] {
		return errors.New("reasons are not compromised and superseded, then at most retired and no-reason")
	}
	for i, r := range a.Reasons {
		if !slices.Contains(adoptReasonWords, r) || slices.Contains(a.Reasons[:i], r) {
			return fmt.Errorf("reasons[%d] is not one of the four reasons, or repeats one", i+1)
		}
	}
	if len(a.Subkeys) > maxAdoptionSubkeys {
		return fmt.Errorf("there are more than %d subkeys", maxAdoptionSubkeys)
	}
	seen := map[string]bool{}
	for i, s := range a.Subkeys {
		at := fmt.Sprintf("subkeys[%d]", i+1)
		switch {
		case !isLowerHex(s.Fingerprint, wanted.FingerprintLen) || seen[s.Fingerprint]:
			return fmt.Errorf("%s: fingerprint is not 40 lower-case hexadecimal digits, or is listed twice", at)
		case s.Algorithm == "" || len(s.Algorithm) > 40 || !printableASCII(s.Algorithm):
			return fmt.Errorf("%s: algorithm is empty, too long or not printable ASCII", at)
		case !slices.Contains(subkeyForms, s.Form):
			return fmt.Errorf("%s: form is not public, stub or with secret", at)
		}
		if err := files.CheckTime(s.Created); err != nil {
			return fmt.Errorf("%s: created %w", at, err)
		}
		seen[s.Fingerprint] = true
	}
	for _, c := range []int64{a.Counts.UserAttributes, a.Counts.AttributesLeftOut, a.Counts.SubkeysLeftOut, a.Counts.UserIDsRevoked, a.Counts.CertificationsByOthers, a.Counts.DuplicatesDropped, a.Counts.UncountedClaims} {
		if c < 0 || c > 1<<31 {
			return errors.New("a count is negative or out of range")
		}
	}
	if !slices.Equal(a.Writes, adoptionWrites(a.Label, a.Fingerprint, a.Reasons)) {
		return errors.New("writes is not the list of the files that a run of this plan writes")
	}
	return nil
}

// expectedSig is a signature that the shape of the plan asks for.
type expectedSig struct {
	kind, subject, reason string
	sigType               int64
	user                  int // the place of the user ID, from 1; 0 for the key
}

// checkSignatures judges the list of signatures against the user IDs and the reasons: a self-signature of each
// user ID that is kept, then of each that is added, the direct-key signature when the key has one, a revocation
// of each user ID that is retired, then the key revocations in the order of the reasons; each by the adopted
// key, with the digest of the bytes it signs and what it says.
func (d *adoptPlanDoc) checkSignatures(primary int) error {
	a := d.Adoption
	var want []expectedSig
	for _, action := range []string{actionKeep, actionAdd} {
		for i, u := range a.UserIDs {
			if u.Action == action {
				want = append(want, expectedSig{kindPrimarySelf, userIDWord(a.Label, i+1), "", sigTypeCertification, i + 1})
			}
		}
	}
	if a.DirectKey {
		want = append(want, expectedSig{kindPrimarySelf, a.Label, "", sigTypeDirectKey, 0})
	}
	for i, u := range a.UserIDs {
		if u.Action == actionRetire {
			want = append(want, expectedSig{kindUserIDRevocation, userIDWord(a.Label, i+1), reasonUserIDGone, sigTypeCertRevoke, i + 1})
		}
	}
	for _, r := range a.Reasons {
		want = append(want, expectedSig{kindPrimaryRevocation, a.Label, r, sigTypeKeyRevocation, 0})
	}
	if len(d.Signatures) != len(want) || len(want) > maxAdoptionSignatures {
		return fmt.Errorf("there are %d, and the user IDs and the reasons ask for %d", len(d.Signatures), len(want))
	}
	template := int64(0)
	for i, s := range d.Signatures {
		w := want[i]
		at := fmt.Sprintf("signatures[%d]", i+1)
		if s.N != int64(i+1) || s.Kind != w.kind || s.Subject != w.subject || s.Key != a.Fingerprint || s.Reason != w.reason || s.SigType != w.sigType {
			return fmt.Errorf("%s is not the %s of %s that the plan asks for at this place", at, w.kind, w.subject)
		}
		if !files.IsDigest(s.TBSSHA256) {
			return fmt.Errorf("%s: tbs_sha256 is not a SHA-256 digest", at)
		}
		if w.sigType == sigTypeKeyRevocation || w.sigType == sigTypeCertRevoke {
			if s.Content != nil {
				return fmt.Errorf("%s: a revocation says nothing of flags and preferences", at)
			}
			continue
		}
		if s.Content == nil {
			return fmt.Errorf("%s: a self-signature has no content", at)
		}
		if err := s.Content.check(a.ValidUntil, len(a.UserIDs)); err != nil {
			return fmt.Errorf("%s: content %w", at, err)
		}
		c := s.Content
		if w.user == 0 {
			if c.Primary || c.Template != 0 {
				return fmt.Errorf("%s: the direct-key signature is no primary mark and takes nothing from a template", at)
			}
			continue
		}
		u := a.UserIDs[w.user-1]
		if c.Primary != u.Primary {
			return fmt.Errorf("%s: the primary mark of the signature is not the primary mark of its user ID", at)
		}
		switch u.Action {
		case actionKeep:
			if c.Template != 0 || c.SourceWeak != u.Weak || c.SourceTied != u.Tied {
				return fmt.Errorf("%s: a user ID that is kept names no template, and its marks are those of its user ID", at)
			}
		case actionAdd:
			if c.Template < 1 || c.Template > int64(len(a.UserIDs)) || a.UserIDs[c.Template-1].Action != actionKeep {
				return fmt.Errorf("%s: the template of a new user ID is not a user ID that is kept", at)
			}
			if template != 0 && template != c.Template {
				return fmt.Errorf("%s: the new user IDs do not take one template", at)
			}
			template = c.Template
			t := a.UserIDs[c.Template-1]
			if c.SourceWeak != t.Weak || c.SourceTied != t.Tied {
				return fmt.Errorf("%s: the marks of a new user ID are not those of its template", at)
			}
			if primary != 0 && a.UserIDs[primary-1].Action == actionKeep && c.Template != int64(primary) {
				return fmt.Errorf("%s: the primary user ID is kept, so it is the template", at)
			}
		}
	}
	return nil
}

// check judges what a self-signature says: the end of the key, which is the new end whatever the user ID; the
// key flags, whose first octet is 0 when they are not written; the preferences, of the types that a re-signing
// carries, in lower-case hexadecimal; the types dropped, once each, in order; and a template that is one of n.
func (c *AdoptContent) check(end string, n int) error {
	switch {
	case c.End != end:
		return errors.New("end is not the end of the key that the plan sets")
	case c.KeyFlags < 0 || c.KeyFlags > 255 || (!c.FlagsWritten && (c.KeyFlags != 0 || c.FlagsTruncated)):
		return errors.New("key_flags is not one octet, or flags that are not written have a value")
	case c.Template < 0 || c.Template > int64(n):
		return errors.New("template is not a place in user_ids")
	case len(c.Prefs) > 16 || len(c.Dropped) > 256:
		return errors.New("too many preferences or dropped types")
	}
	for i, p := range c.Prefs {
		switch p.Type {
		case 11, 21, 22, 23, 30, 39:
		default:
			return fmt.Errorf("prefs[%d] has a type that a re-signing does not carry", i+1)
		}
		if p.Data == "" || len(p.Data) > 2*255 || len(p.Data)%2 != 0 || !isLowerHex(p.Data, len(p.Data)) {
			return fmt.Errorf("prefs[%d] has data that is not lower-case hexadecimal bytes", i+1)
		}
	}
	for i, t := range c.Dropped {
		if t < 0 || t > 255 || (i > 0 && t <= c.Dropped[i-1]) {
			return errors.New("dropped is not a list of subpacket types, each once, from the lowest")
		}
	}
	return nil
}

// checkLeavesOut judges leaves_out: the delegations by their names, the encryption of the root, then the requests
// by their names, each with the one reason of its kind.
func (d *adoptPlanDoc) checkLeavesOut(rootName string) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("the plan is not the plan of an adoption: leaves_out "+format, args...)
	}
	if len(d.LeavesOut) > wanted.MaxPersonalDelegations+1+maxRequestNames {
		return bad("is longer than an adoption leaves out")
	}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		stage, name, ok := leftOutPlace(l, rootName)
		if !ok {
			return bad("[%d] is not a delegation, the encryption or a request with the reason of its kind", i)
		}
		if stage < prevStage || (stage == prevStage && name <= prevName) {
			return bad("is not in the order: delegations, the encryption, then requests, each by name")
		}
		prevStage, prevName = stage, name
	}
	return nil
}

// leftOutPlace tells which kind of thing an entry of leaves_out names (0 a delegation, 1 the encryption, 2 a
// request) and its name, and whether the entry is well formed with the reason of its kind.
func leftOutPlace(l LeftOut, rootName string) (stage int, name string, ok bool) {
	return leftOutPlaceAs(l, rootName, leftOutDelegation, leftOutEncryption, leftOutReason)
}

// leftOutPlaceAs is [leftOutPlace] with the reasons of the plan that the entry is in: an adoption and a change of
// user IDs leave the same things out with reasons of their own.
func leftOutPlaceAs(l LeftOut, rootName, delegation, encryption, request string) (stage int, name string, ok bool) {
	if n, found := strings.CutPrefix(l.Object, leftOutDelegationPrefix); found {
		return 0, n, l.Reason == delegation && wanted.ValidName(n) == nil
	}
	if l.Object == rootName+"/"+leftOutEncryptionWord {
		return 1, "", l.Reason == encryption
	}
	if n, found := strings.CutPrefix(l.Object, "requests/"); found {
		return 2, n, l.Reason == request && fsx.CheckName(n) == nil
	}
	return 0, "", false
}
