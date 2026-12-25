package ceremony

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// The reason codes of the refusals of an adoption that is planned (exit code 3). Each is refused before
// anything is written.
const (
	// ReasonImportRefused is an exported file that the reader of a key refuses: not the packets of one
	// transferable key, a file longer than the most that it reads, a limit, an algorithm or a version that is
	// not taken. The text says which, and holds no path and no name of the file.
	ReasonImportRefused = "import-refused"
	// ReasonImportKeyDiffers is an exported key that is not the key that the root file wants.
	ReasonImportKeyDiffers = "import-key-differs"
	// ReasonKeyRevoked is a key that a revocation of its own revokes.
	ReasonKeyRevoked = "key-revoked"
	// ReasonRevocationUnread is a revocation, on the key, a user ID or a subkey, that another key made or that
	// could not be read: the key may be revoked although its certificate does not show it.
	ReasonRevocationUnread = "revocation-unread"
	// ReasonPrimaryNoSecret is an exported file that does not hold the secret of the primary key.
	ReasonPrimaryNoSecret = "primary-no-secret"
	// ReasonUncountedNewer is a signature that claims to be the key's own, that was not counted and that is
	// newer than the newest one that counted, is not before the ceremony time or has no time.
	ReasonUncountedNewer = "uncounted-newer"
	// ReasonTimeBeforeKey is a ceremony time that is not after the newest signature that counts in the key, or
	// is before the key was made.
	ReasonTimeBeforeKey = "time-before-key"
	// ReasonExpiryBound is a valid_until that is not after the ceremony time or is more than 36 months after it.
	ReasonExpiryBound = "expiry-bound"
	// ReasonUserIDText is a wanted user ID that the rule of the text of a new user ID refuses.
	ReasonUserIDText = "user-id-text"
	// ReasonUserIDExisting is a live user ID of the key that cannot be signed again (it is not UTF-8, or holds a
	// control or format character) and that the wanted files do not retire.
	ReasonUserIDExisting = "user-id-existing"
	// ReasonUserIDNotLive is a wanted user ID to retire that the key does not have live, or a wanted user ID that
	// the key has and has retired already.
	ReasonUserIDNotLive = "user-id-not-live"
	// ReasonNoLiveUserID is a key with no user ID that would stay live and that a new user ID could take its
	// flags and preferences from.
	ReasonNoLiveUserID = "no-live-user-id"
	// ReasonTemplateAmbiguous is a new primary user ID with live user IDs that do not carry the same key flags
	// and preferences: ritueel cannot tell which one the new user ID takes them from.
	ReasonTemplateAmbiguous = "template-ambiguous"
	// ReasonUserIDLocal is a live user ID of the key, or the direct-key signature, whose newest signature carries the
	// subpacket "exportable certification": a program writes it for a user ID that the person keeps local, and a new
	// signature never carries it, so the user ID would be published with the key.
	ReasonUserIDLocal = "user-id-local"
	// ReasonAdoptionRefused is any other refusal of the planning of the signatures, passed on with its text.
	ReasonAdoptionRefused = "adoption-refused"
	// ReasonAdoptionLimit is a certificate that would pass a limit of the reader that reads it back.
	ReasonAdoptionLimit = "adoption-limit"
)

// refuseAdoption is a refusal with one reason code, exit code 3, and the line for a person.
func refuseAdoption(code, format string, args ...any) error {
	return &RefusedError{Reasons: []string{code}, Msg: fmt.Sprintf(format, args...) + "; nothing was written"}
}

// adoptWanted is what an adoption takes from the wanted files, as plain values: the person of ritueel.yaml, the
// one key of the root file, the user IDs of want/openpgp.yaml and the reasons of the root file.
type adoptWanted struct {
	Person  wanted.Person
	Key     wanted.Key
	Users   []wanted.UserID
	Reasons []string
	// Root is the path of the root file, for the text of a refusal.
	Root string
	// Test is the test mark of the root file: the key is a test key.
	Test bool
}

// uidShown names a user ID by its place in the list of the plan and by the first eight characters of its
// digest, never by its text: the text of a user ID of a key can be anything.
func uidShown(k int, text string) string {
	sum := sha256.Sum256([]byte(text))
	return fmt.Sprintf("user ID %d (digest %s)", k, hex.EncodeToString(sum[:4]))
}

// readExport reads the exported file for its public facts. It asks for no passphrase and opens no secret.
func readExport(export []byte) (*openpgp.ForeignKey, error) {
	fk, err := openpgp.ReadForeignKey(export)
	switch {
	case err == nil:
		return fk, nil
	case errors.Is(err, openpgp.ErrForeignNoSecret):
		return nil, refuseAdoption(ReasonPrimaryNoSecret, "the exported file does not hold the secret of the primary key (%v): export the secret key from your own OpenPGP program, not the public key and not a key whose secret is on a card", errText(err))
	case errors.Is(err, openpgp.ErrForeignKey):
		return nil, refuseAdoption(ReasonImportRefused, "the exported file is refused (%v)", errText(err))
	}
	return nil, fmt.Errorf("the exported file could not be read: %w", err)
}

// errText is the text of an error of the reader of a key, which holds no byte of the file, without the name of
// its package.
func errText(err error) string {
	return plainLimits(strings.TrimPrefix(err.Error(), "openpgp: "))
}

// limitWords name, for a person, the limits of the reader of a key, which its texts name by a Go constant.
var limitWords = map[string]string{
	"MaxForeignKeyBytes":          "the limit for the size of a key file",
	"MaxForeignPackets":           "the limit for the number of packets of a key",
	"MaxForeignUserIDs":           "the limit for the number of user IDs",
	"MaxForeignSubkeys":           "the limit for the number of subkeys",
	"MaxForeignSignatures":        "the limit for the number of signatures on one part of a key",
	"MaxForeignPacketBytes":       "the limit for the size of one packet",
	"MaxForeignPassphraseBytes":   "the limit for the size of a passphrase",
	"MaxForeignUserIDBytes":       "the limit for the size of a user ID",
	"MaxForeignHashedBytes":       "the limit for the bytes that the checks of the signatures hash",
	"MaxForeignVerifications":     "the limit for the number of signature checks",
	"MaxForeignClaimedSignatures": "the limit for the number of signatures that the key answers for",
	"MaxAdoptedPacketBytes":       "the limit for the size of the secret key packet of an adopted key",
}

var (
	limitName  = regexp.MustCompile(`Max[A-Za-z]+`)
	limitCount = regexp.MustCompile(`Max[A-Za-z]+ \((\d+)( bytes)?\)`)
)

// plainLimits writes the limits of the reader of a key in words, where a text names them by a Go constant. A name
// followed by its number, as in "more than MaxForeignUserIDs (32) user IDs" or "longer than MaxForeignKeyBytes (8388608
// bytes)", is written as the number alone, so that the words that follow it say what is counted ("more than 32 user
// IDs", "more than 32 user attributes"); a name on its own is written by its words.
func plainLimits(text string) string {
	text = limitCount.ReplaceAllString(text, "$1$2")
	return limitName.ReplaceAllStringFunc(text, func(name string) string {
		if w, ok := limitWords[name]; ok {
			return w
		}
		return name
	})
}

// reasonOf is the reason of the profile that a word of a root file names.
func reasonOf(word string) (openpgp.Reason, bool) {
	switch word {
	case "compromised":
		return openpgp.Compromised, true
	case "superseded":
		return openpgp.Superseded, true
	case "retired":
		return openpgp.Retired, true
	case "no-reason":
		return openpgp.NoReason, true
	}
	return openpgp.Reason{}, false
}

// reasonWords are the reasons of the key revocations that an adoption makes, as words: compromised and
// superseded always (record 0007, rule 21), then the others that the root file lists, in its order.
func reasonWords(listed []string) []string {
	out := []string{"compromised", "superseded"}
	for _, w := range listed {
		if !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// adoptionOf judges the exported key against the wanted files at the ceremony time at, and returns the member
// adoption of the plan and its signatures. Each refusal is one reason code (the constants above), in this order:
// the key is not the wanted key; it is revoked; a revocation that was not read; claims that were not counted and
// that are not older; a ceremony time that is not after the key; an end that is out of bounds; a wanted user ID
// that breaks the rule of the text; a user ID to retire that the key does not have live; a live user ID that
// cannot be signed again; no user ID that stays; a template that is not clear; and whatever the planning of the
// signatures refuses. The export holds the key as read; exportSHA is its digest.
func adoptionOf(w adoptWanted, fk *openpgp.ForeignKey, exportSHA string, at time.Time) (*Adoption, []AdoptSignature, error) {
	built, err := adoptionBuild(w, fk, exportSHA, at)
	if err != nil {
		return nil, nil, err
	}
	return built.adoption, built.sigs, nil
}

// adoptionBuilt is everything that [adoptionBuild] makes: the member adoption and the signatures of the plan, and
// what the signing of the plan needs, which is the parameters of the planning and the entries that the planning
// gave, so that the plan that a person confirms and the run that signs it come from one code.
type adoptionBuilt struct {
	adoption *Adoption
	sigs     []AdoptSignature
	params   openpgp.AdoptionParams
	planned  []openpgp.PlannedSignature
	entries  []idPlan
}

// adoptionBuild is [adoptionOf] with the parameters and the planned entries kept: the one place where the facts of
// an adoption are judged, for the plan that is made and for the plan that is verified again before it is run.
func adoptionBuild(w adoptWanted, fk *openpgp.ForeignKey, exportSHA string, at time.Time) (*adoptionBuilt, error) {
	b := fk.SigningBasis()
	if b.Fingerprint == "" {
		return nil, errors.New("the exported key was not read, so no plan is made")
	}
	if fk.Primary.Fingerprint != w.Key.Fingerprint || b.Fingerprint != w.Key.Fingerprint {
		return nil, refuseAdoption(ReasonImportKeyDiffers, "the exported file holds the key %s, and %s asks for the key %s: it is the key of another person or another file", groupedFingerprint(b.Fingerprint), jsonset.EscapeExact(w.Root), groupedFingerprint(w.Key.Fingerprint))
	}
	if err := refuseKeyState(fk, b, at); err != nil {
		return nil, err
	}
	perUser, perDirect, err := uncountedByComponent(fk, b)
	if err != nil {
		return nil, err
	}
	if why := w.Key.ExpiryProblem(at); why != "" {
		return nil, refuseAdoption(ReasonExpiryBound, "the end of the key is refused at the time of this plan: %s", why)
	}
	if err := refuseUserIDRules(w, b, fk); err != nil {
		return nil, err
	}
	if err := refuseTestMarks(w, b); err != nil {
		return nil, err
	}
	params, entries, err := adoptionParams(w, b, at)
	if err != nil {
		return nil, err
	}
	plan, err := openpgp.PlanAdoption(fk, params)
	if err != nil {
		return nil, planRefusal(err, entries)
	}
	a, sigs, err := adoptionDoc(w, fk, b, plan, entries, params.ExpiresAt, exportSHA, perUser, perDirect)
	if err != nil {
		return nil, err
	}
	return &adoptionBuilt{adoption: a, sigs: sigs, params: params, planned: plan.Signatures, entries: entries}, nil
}

// refuseKeyState refuses the key as a whole: a revocation of its own, revocations that were not read, claims that
// were not counted, and a ceremony time that is not after the key.
func refuseKeyState(fk *openpgp.ForeignKey, b openpgp.ForeignBasis, at time.Time) error {
	if fk.Primary.Revoked || b.Revoked {
		return refuseAdoption(ReasonKeyRevoked, "the exported key is revoked by a revocation of its own, and a revoked key is not adopted")
	}
	unread := func(level string, others, unreadable int) error {
		return refuseAdoption(ReasonRevocationUnread, "the exported file holds a revocation on %s that another key made or that could not be read (%d by other keys, %d unreadable): the key may be revoked although its certificate does not show it; look at the key in your own OpenPGP program and export it again", level, others, unreadable)
	}
	if fk.OtherKeyRevocations > 0 || fk.UnreadableRevocations > 0 {
		return unread("the key", fk.OtherKeyRevocations, fk.UnreadableRevocations)
	}
	for i, u := range fk.UserIDs {
		if u.OtherRevocations > 0 || u.UnreadableRevocations > 0 {
			return unread(fmt.Sprintf("a user ID (number %d of the file, digest %s)", i+1, digestPrefix(u.Text)), u.OtherRevocations, u.UnreadableRevocations)
		}
	}
	for i, s := range fk.Subkeys {
		if s.OtherRevocations > 0 || s.UnreadableRevocations > 0 {
			return unread(fmt.Sprintf("a subkey (number %d of the file)", i+1), s.OtherRevocations, s.UnreadableRevocations)
		}
	}
	if n := fk.UncountedClaims; n > 0 {
		newest := fk.UncountedClaimsNewest
		what := fmt.Sprintf("the exported file holds %s that %s to be made by this key and that ritueel cannot count (%s)", plural(int64(n), "signature", "signatures"), agree(int64(n), "claims", "claim"), uncountedCauses)
		var why string
		switch {
		case newest.IsZero():
			why = fmt.Sprintf("%s no time that can be compared with the newest signature that ritueel counted, so %s", agree(int64(n), "it carries", "they carry"), agree(int64(n), "it may be newer", "one of them may be newer"))
		case !newest.Before(b.Newest):
			why = fmt.Sprintf("%s (%s) is as new as, or newer than, the newest signature that ritueel counted (%s), and two signatures of one second cannot be ordered", agree(int64(n), "it", "the newest of them"), timeText(newest), timeText(b.Newest))
		case !newest.Before(at):
			why = fmt.Sprintf("%s (%s) is not before the ceremony time (%s), which a wrong clock of this machine can also cause: check the clock first", agree(int64(n), "it", "the newest of them"), timeText(newest), timeText(at))
		}
		if why != "" {
			return refuseAdoption(ReasonUncountedNewer, "%s: %s, %s", what, why, uncountedAdvice(int64(n)))
		}
	}
	if at.Before(fk.Primary.Created) || !at.After(b.Newest) {
		return refuseAdoption(ReasonTimeBeforeKey, "the ceremony time %s is not after the newest signature that counts in the key (%s) or is before the key was made (%s): check the clock of this machine", timeText(at), timeText(b.Newest), timeText(fk.Primary.Created))
	}
	return nil
}

// uncountedStatus tells whether the reader leaves a signature that claims the key out because of its hash, a
// critical subpacket that it does not know or a form that it cannot read.
func uncountedStatus(st openpgp.SignatureStatus) bool {
	switch st {
	case openpgp.SignatureWeakHash, openpgp.SignatureHashNotAccepted, openpgp.SignatureUnknownCritical, openpgp.SignatureUnreadable:
		return true
	}
	return false
}

// uncountedAdvice is what a person does about the signatures that ritueel cannot count, n of them.
func uncountedAdvice(n int64) string {
	them := agree(n, "it", "them")
	return "and another OpenPGP program may count " + them + " above the new signatures; export the key again without " + them + " (an OpenPGP program can usually export a key without signatures it does not need) and make the plan again"
}

// addedUserIDs are the exact texts of the user IDs that the wanted files add: the person's own and each further one
// that is not retired, when the key has no user ID of those bytes, live or not.
func addedUserIDs(w adoptWanted, at map[string]int) []string {
	var out []string
	if _, have := at[personText(w.Person)]; !have {
		out = append(out, personText(w.Person))
	}
	for _, u := range w.Users {
		text := openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text()
		if _, have := at[text]; !u.Retire && !have {
			out = append(out, text)
		}
	}
	return out
}

// shownUserText is a user ID by its text alone, in the form of [shownUserID] with no number.
func shownUserText(text string) string {
	if isPlainUserID(text) {
		return `"` + text + `"`
	}
	return escapeUserID(text) + " (shown escaped: it is not plain text)"
}

// uncountedCauses name why a signature that claims the key is not counted.
const uncountedCauses = "a hash that is not accepted, a subpacket that is not accepted, a signature that is marked local (not exportable), or a form that cannot be read"

// uncountedByComponent judges, for each live user ID of the key and for the direct-key signature, the signatures
// that claim the primary and that the reader did not count (a hash it does not accept, an unknown critical
// subpacket, a mark that it does not read or a form it cannot read), against the newest signature that it did count
// for the same component. One that has no time or is not older than that signature (as new as it, or newer: a tie
// cannot be ordered) may be the person's last word on the component, and a new
// signature made from the older source would overrule it: the adoption is refused with [ReasonUncountedNewer],
// naming the user ID by its place and digest. A direct-key claim with no counted direct-key signature is refused too.
// Older ones are returned, by the exact text of the user ID and for the direct-key signature, to be shown.
func uncountedByComponent(fk *openpgp.ForeignKey, b openpgp.ForeignBasis) (map[string]int64, int64, error) {
	uncounted := uncountedStatus
	perUser := map[string]int64{}
	place := 0
	for _, u := range b.UserIDs {
		if u.Revoked {
			continue
		}
		place++
		var all, notOlder int64
		for _, v := range fk.UserIDs {
			if v.Text != u.Text {
				continue
			}
			for _, sg := range v.Signatures {
				if !isCertificationType(sg.Type) || !uncounted(sg.Status) {
					continue
				}
				all++
				if sg.Created.IsZero() || !sg.Created.Before(u.Signed) {
					notOlder++
				}
			}
		}
		if notOlder > 0 {
			return nil, 0, refuseAdoption(ReasonUncountedNewer, "%s has %s that %s to be made by this key and that ritueel cannot count (%s), and %s no time or %s as new as, or newer than, the signature that ritueel counted for it, so the last word of the person on it may be one that ritueel cannot read, %s", uidShown(place, u.Text), plural(all, "signature", "signatures"), agree(all, "claims", "claim"), uncountedCauses, fmt.Sprintf("%d of them", notOlder)+" "+agree(notOlder, "carries", "carry"), agree(notOlder, "is", "are"), uncountedAdvice(all))
		}
		if all > 0 {
			perUser[u.Text] = all
		}
	}
	var counted time.Time
	var all, notOlder int64
	for _, sg := range fk.KeySignatures {
		switch {
		case sg.Type != directKeyType:
		case sg.Status.Counts():
			if sg.Created.After(counted) {
				counted = sg.Created
			}
		case uncounted(sg.Status):
			all++
		}
	}
	for _, sg := range fk.KeySignatures {
		if sg.Type == directKeyType && uncounted(sg.Status) && (sg.Created.IsZero() || !b.DirectHave || !sg.Created.Before(counted)) {
			notOlder++
		}
	}
	if notOlder > 0 {
		return nil, 0, refuseAdoption(ReasonUncountedNewer, "the direct-key signatures of the key include %s that ritueel cannot count (%s) and that %s no time, %s as new as, or newer than, the one that ritueel counted, or %s none that it counted, so the last word of the person on %s may be one that ritueel cannot read, %s", plural(notOlder, "signature", "signatures"), uncountedCauses, agree(notOlder, "carries", "carry"), agree(notOlder, "is", "are"), agree(notOlder, "has", "have"), agree(notOlder, "it", "them"), uncountedAdvice(notOlder))
	}
	return perUser, all, nil
}

// The signature types of a certification of a user ID (0x10 to 0x13) and of a direct-key signature (0x1F).
const directKeyType = 0x1F

func isCertificationType(t uint8) bool { return t >= 0x10 && t <= 0x13 }

// digestPrefix is the first eight characters of the SHA-256 of text, in lower-case hexadecimal.
func digestPrefix(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:4])
}

// idPlan is one user ID of the plan while it is built: the exact text and what happens to it.
type idPlan struct {
	text    string
	action  string
	named   bool
	primary bool
	basis   int // the place in the basis, or -1 for a new one
	id      openpgp.NewIdentity
}

// personText is the primary user ID of the key: "Name <address>" of the person of ritueel.yaml.
func personText(p wanted.Person) string {
	return openpgp.NewIdentity{Name: p.Name, Address: p.Address}.Text()
}

// ReasonTestMarkUserID is the reason of a user ID whose test mark does not fit the key.
const ReasonTestMarkUserID = "test-mark-user-id"

// refuseTestMarkUserID holds one user ID that the key keeps, or that the wanted files give it, to the mark of the
// key: every one of a test key ends its name " (TEST ONLY)", and none of any other key does.
func refuseTestMarkUserID(test bool, userID string) error {
	switch {
	case openpgp.HasTestMark(userID) == test:
		return nil
	case test:
		return refuseAdoption(ReasonTestMarkUserID, "the root file marks a test key, and the name of the user ID %s does not end \" (TEST ONLY)\": make a throw-away key in your own OpenPGP program with the comment TEST ONLY, write the name with \" (TEST ONLY)\" at its end in ritueel.yaml and %s, and export that key; a user ID without the mark can also be retired", shownUserText(userID), wanted.UserIDsPath)
	}
	return refuseAdoption(ReasonTestMarkUserID, "the name of the user ID %s ends \" (TEST ONLY)\", and the root file marks no test key: a marked key is a throw-away key and goes only into a test bundle (ritueel new --template personal --test-root); write the name without the mark, or retire that user ID", shownUserText(userID))
}

// refuseTestMarks holds each user ID that the certificate would keep to [refuseTestMarkUserID]: the live ones of the
// key that the wanted files do not retire, and the ones that they add.
func refuseTestMarks(w adoptWanted, b openpgp.ForeignBasis) error {
	at := make(map[string]int, len(b.UserIDs))
	retired := map[string]bool{}
	for i, u := range b.UserIDs {
		at[u.Text] = i
	}
	for _, u := range w.Users {
		if u.Retire {
			retired[openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text()] = true
		}
	}
	kept := addedUserIDs(w, at)
	for _, u := range b.UserIDs {
		if !u.Revoked && !retired[u.Text] {
			kept = append(kept, u.Text)
		}
	}
	for _, text := range kept {
		if err := refuseTestMarkUserID(w.Test, text); err != nil {
			return err
		}
	}
	return nil
}

// refuseUserIDRules holds the wanted user IDs and the live user IDs of the key to the rules of the text.
func refuseUserIDRules(w adoptWanted, b openpgp.ForeignBasis, fk *openpgp.ForeignKey) error {
	at := make(map[string]int, len(b.UserIDs))
	for i, u := range b.UserIDs {
		at[u.Text] = i
	}
	check := func(where string, id openpgp.NewIdentity) error {
		if err := id.Check(); err != nil {
			return refuseAdoption(ReasonUserIDText, "%s is a user ID that cannot be signed: %s", where, errText(err))
		}
		return nil
	}
	if err := check("the person of ritueel.yaml", openpgp.NewIdentity{Name: w.Person.Name, Address: w.Person.Address}); err != nil {
		return err
	}
	for i, u := range w.Users {
		if err := check(fmt.Sprintf("user_ids[%d] of %s", i+1, wanted.UserIDsPath), openpgp.NewIdentity{Name: u.Name, Address: u.Address}); err != nil {
			return err
		}
	}
	live := func(text string) (found, isLive bool) {
		i, ok := at[text]
		return ok, ok && !b.UserIDs[i].Revoked
	}
	if found, isLive := live(personText(w.Person)); found && !isLive {
		return refuseAdoption(ReasonUserIDNotLive, "the user ID of the person in ritueel.yaml is on the key and is revoked already, and the person's user ID is the primary one: sign it again in your own OpenPGP program and export the key again")
	}
	for i, u := range w.Users {
		text := openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text()
		found, isLive := live(text)
		switch {
		case u.Retire && !isLive:
			return refuseAdoption(ReasonUserIDNotLive, "user_ids[%d] of %s retires a user ID that the key does not have, or has revoked already (the text must be the same, character for character)", i+1, wanted.UserIDsPath)
		case !u.Retire && found && !isLive:
			return refuseAdoption(ReasonUserIDNotLive, "user_ids[%d] of %s names a user ID that the key has and has revoked already", i+1, wanted.UserIDsPath)
		}
	}
	retiring := map[string]bool{}
	for _, u := range w.Users {
		if u.Retire {
			retiring[openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text()] = true
		}
	}
	// The limits of the reader that reads the certificate back, in plain words and before any planning.
	added := addedUserIDs(w, at)
	if n := len(b.UserIDs) + len(added); n > openpgp.MaxForeignUserIDs {
		return refuseAdoption(ReasonAdoptionLimit, "the key would have %d user IDs after this plan (it has %d and the wanted files add %d), and ritueel takes at most %d; retire some of them in your own OpenPGP program and export the key again", n, len(b.UserIDs), len(added), openpgp.MaxForeignUserIDs)
	}
	for i, u := range b.UserIDs {
		if len(u.Text) > openpgp.MaxForeignUserIDBytes {
			return refuseAdoption(ReasonAdoptionLimit, "a user ID of the key (number %d) is longer than %d bytes, the most that ritueel takes; change it in your own OpenPGP program and export the key again", i+1, openpgp.MaxForeignUserIDBytes)
		}
	}
	place := 0
	for _, u := range b.UserIDs {
		if u.Revoked {
			continue
		}
		place++
		if !u.TextOK && !retiring[u.Text] {
			return refuseAdoption(ReasonUserIDExisting, "%s cannot be signed again: it is not UTF-8, or holds a control or format character; change it in your own OpenPGP program and export the key again", shownUserID(place, u.Text))
		}
	}
	// A user ID that the wanted files add, and whose exact bytes the export holds with signatures that claim the
	// key and none that counts: the person's last word on it is one that ritueel cannot read, and ritueel does not
	// sign over it.
	for _, text := range added {
		var all int64
		counted := false
		for _, v := range fk.UserIDs {
			if v.Text != text {
				continue
			}
			for _, sg := range v.Signatures {
				// Only a counted certification counts: a counted revocation of the user ID is no word of the person
				// that ritueel can sign over.
				switch {
				case !isCertificationType(sg.Type):
				case sg.Status.Counts():
					counted = true
				case uncountedStatus(sg.Status):
					all++
				}
			}
		}
		if all > 0 && !counted {
			return refuseAdoption(ReasonUncountedNewer, "the wanted files add the user ID %s, and the exported file holds %s for it that %s to be made by this key and that ritueel cannot count (%s) and none that it counts: the last word of the person on it is one that ritueel cannot read, and ritueel does not sign over it; %s", shownUserText(text), plural(all, "signature", "signatures"), agree(all, "claims", "claim"), uncountedCauses, uncountedAdvice(all))
		}
	}
	// A new signature never carries the subpacket "exportable certification" (type 4). A source that carries it at
	// all, with any value, is refused: the foundation shows that the type is dropped and not its value, so a user ID
	// that the person keeps local would be signed again as an ordinary one and published with the key.
	place = 0
	for _, u := range b.UserIDs {
		if u.Revoked {
			continue
		}
		place++
		if slices.Contains(u.Dropped, exportableCertification) {
			return refuseAdoption(ReasonUserIDLocal, "the newest self-signature of %s carries a mark about being exportable, and ritueel would publish the user ID with the key; sign it again without the mark in your own OpenPGP program, or export the key without that user ID, and make the plan again", uidShown(place, u.Text))
		}
	}
	if b.DirectHave && slices.Contains(b.DirectDropped, exportableCertification) {
		return refuseAdoption(ReasonUserIDLocal, "the direct-key signature of the key carries a mark about being exportable, and ritueel would publish what it covers with the key; sign it again without the mark in your own OpenPGP program, or export the key without it, and make the plan again")
	}
	return nil
}

// exportableCertification is the type of the signature subpacket "exportable certification" (RFC 9580, section
// 5.2.3.19).
const exportableCertification = 4

// adoptionParams builds the parameters of the planning from the wanted files and the basis of the key, and the
// user IDs of the plan in their order: the live ones of the key in the order of the basis, then the new ones.
func adoptionParams(w adoptWanted, b openpgp.ForeignBasis, at time.Time) (openpgp.AdoptionParams, []idPlan, error) {
	index := make(map[string]int, len(b.UserIDs))
	for i, u := range b.UserIDs {
		index[u.Text] = i
	}
	person := personText(w.Person)
	named := map[string]bool{person: true}
	retire := map[string]bool{}
	var adding []openpgp.NewIdentity
	var retiring []string
	consider := []openpgp.NewIdentity{{Name: w.Person.Name, Address: w.Person.Address}}
	for _, u := range w.Users {
		id := openpgp.NewIdentity{Name: u.Name, Address: u.Address}
		named[id.Text()] = true
		if u.Retire {
			retire[id.Text()] = true
			retiring = append(retiring, id.Text())
			continue
		}
		consider = append(consider, id)
	}
	for _, id := range consider {
		if _, have := index[id.Text()]; !have {
			adding = append(adding, id)
		}
	}
	var entries []idPlan
	var kept []int
	for i, u := range b.UserIDs {
		if u.Revoked {
			continue
		}
		e := idPlan{text: u.Text, named: named[u.Text], primary: u.Text == person, basis: i}
		if retire[u.Text] {
			e.action = actionRetire
		} else {
			e.action = actionKeep
			kept = append(kept, i)
		}
		entries = append(entries, e)
	}
	for _, id := range adding {
		entries = append(entries, idPlan{text: id.Text(), action: actionAdd, named: true, primary: id.Text() == person, basis: -1, id: id})
	}
	params := openpgp.AdoptionParams{
		CeremonyTime:     at,
		ExpiresAt:        w.Key.ValidUntil.Time(),
		Adding:           adding,
		Retiring:         retiring,
		PrimaryUserID:    person,
		ResignWeakDirect: b.DirectHave && b.DirectWeak,
	}
	for _, i := range kept {
		if b.UserIDs[i].Weak {
			params.ResignWeak = append(params.ResignWeak, b.UserIDs[i].Text)
		}
	}
	for _, word := range reasonWords(w.Reasons) {
		r, _ := reasonOf(word)
		params.Reasons = append(params.Reasons, r)
	}
	if len(adding) > 0 && !slices.ContainsFunc(entries, func(e idPlan) bool { return e.primary && e.basis >= 0 }) {
		// The primary user ID is new: the user ID that the new ones take their flags and preferences from must be
		// named, and it is not chosen between user IDs that differ.
		tpl, err := templateOf(b, kept, entries)
		if err != nil {
			return params, entries, err
		}
		params.TemplateUserID = tpl
	}
	return params, entries, nil
}

// carried is what a builder copies from a user ID into a new one: the key flags and whether they are written,
// the carried preferences and the dropped types.
func carried(u openpgp.ForeignBasisUserID) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%v/%d/%v|", u.FlagsPresent, u.KeyFlags, u.FlagsTruncated)
	for _, p := range u.Prefs {
		fmt.Fprintf(&sb, "%d:%x,", p.Type, p.Data)
	}
	fmt.Fprintf(&sb, "|%v", u.Dropped)
	return sb.String()
}

// templateOf is the first kept live user ID when every kept one carries what a builder copies, and a refusal that
// names the ones that differ (by their place and digest) when they do not. With no kept user ID it returns the
// empty text, and the planning refuses with its own words.
func templateOf(b openpgp.ForeignBasis, kept []int, entries []idPlan) (string, error) {
	if len(kept) == 0 {
		return "", nil
	}
	first := b.UserIDs[kept[0]]
	var differ []string
	for _, i := range kept[1:] {
		if carried(b.UserIDs[i]) != carried(first) {
			differ = append(differ, uidShown(placeOf(entries, i), b.UserIDs[i].Text))
		}
	}
	if len(differ) > 0 {
		return "", refuseAdoption(ReasonTemplateAmbiguous, "the person of ritueel.yaml has no user ID on the key yet, so a new primary user ID takes its key flags and preferences from a user ID of the key, and the live user IDs of the key do not agree: %s differ from %s; make them agree in your own OpenPGP program, export the key again, or put the person's user ID on the key there first", strings.Join(differ, ", "), uidShown(placeOf(entries, kept[0]), first.Text))
	}
	return first.Text, nil
}

// placeOf is the place (from 1) in the list of the plan of the user ID of the basis at index i.
func placeOf(entries []idPlan, i int) int {
	for k, e := range entries {
		if e.basis == i {
			return k + 1
		}
	}
	return 0
}

// planRefusal turns a refusal of the planning of the signatures into the refusal of the ceremony, with its text.
func planRefusal(err error, entries []idPlan) error {
	text := errText(err)
	switch {
	case errors.Is(err, openpgp.ErrAdoptionLimit):
		return refuseAdoption(ReasonAdoptionLimit, "the adopted certificate would pass a limit of the reader that reads it back: %s", text)
	case !slices.ContainsFunc(entries, func(e idPlan) bool { return e.action == actionKeep }):
		// The text of the planning names a parameter of the program, so it is not passed on for this reason.
		return refuseAdoption(ReasonNoLiveUserID, "after this plan no user ID of the key would be live: the key has none that is live, or the wanted files retire every one of them, and the person's user ID is new on the key, so there is no user ID of the key to take its key flags and preferences from; keep one of the user IDs of the key (take its entry out of %s), or put the person's user ID on the key in your own OpenPGP program, and export the key again", wanted.UserIDsPath)
	}
	return refuseAdoption(ReasonAdoptionRefused, "the signatures of the adoption cannot be planned: %s", text)
}

// groupedFingerprint is a fingerprint of 40 hexadecimal digits in capitals, in groups of four with two spaces in
// the middle, the way an OpenPGP program prints it. Any other text is returned as it is.
func groupedFingerprint(fp string) string {
	if len(fp) != wanted.FingerprintLen {
		return jsonset.EscapeExact(fp)
	}
	up := strings.ToUpper(fp)
	var parts []string
	for i := 0; i < len(up); i += 4 {
		parts = append(parts, up[i:i+4])
	}
	return strings.Join(parts[:5], " ") + "  " + strings.Join(parts[5:], " ")
}

// endWord is the end of a key as the plan says it: a time, or "never" for the zero time.
func endWord(t time.Time) string {
	if t.IsZero() {
		return endNever
	}
	return timeText(t)
}

// adoptionDoc builds the member adoption and the signatures of the plan from the planned signatures.
func adoptionDoc(w adoptWanted, fk *openpgp.ForeignKey, b openpgp.ForeignBasis, plan *openpgp.AdoptionPlan, entries []idPlan, end time.Time, exportSHA string, perUser map[string]int64, perDirect int64) (*Adoption, []AdoptSignature, error) {
	a := &Adoption{
		Label:             w.Key.Label,
		Fingerprint:       b.Fingerprint,
		Created:           timeText(fk.Primary.Created),
		Algorithm:         fk.Primary.Algorithm.String(),
		SecretProtected:   fk.Primary.Secret == openpgp.SecretProtected,
		ExportSHA256:      exportSHA,
		CertificateSHA256: hex.EncodeToString(b.CertificateSHA256[:]),
		ValidUntil:        timeText(end),
		EndBefore:         endNever,
		EndSourcesAgree:   b.ExpiryAgree,
		DirectKey:         b.DirectHave,
		Reasons:           reasonWords(w.Reasons),
	}
	if !b.ExpiryEarliest.IsZero() {
		a.EndBefore = timeText(b.ExpiryEarliest)
	}
	if b.DirectHave {
		a.DirectEnd = endWord(b.DirectEnd)
		a.DirectUncounted = perDirect
	}
	a.Writes = adoptionWrites(a.Label, a.Fingerprint, a.Reasons)
	place := make(map[string]int, len(entries))
	for k, e := range entries {
		place[e.text] = k + 1
		u := AdoptUserID{SHA256: digestHex([]byte(e.text)), Action: e.action, Named: e.named, Primary: e.primary}
		if isPlainUserID(e.text) {
			u.Text = e.text
		} else {
			u.Escaped = escapeUserID(e.text)
		}
		if e.basis >= 0 {
			src := b.UserIDs[e.basis]
			u.WasPrimary, u.End, u.Uncounted = src.Primary, endWord(src.KeyExpires), perUser[e.text]
			if e.action == actionKeep {
				u.Weak, u.Tied = src.Weak, src.Tied
			}
		}
		a.UserIDs = append(a.UserIDs, u)
	}
	for _, s := range b.Subkeys {
		sub := AdoptSubkey{Fingerprint: s.Fingerprint, Algorithm: s.Algorithm.String(), Revoked: s.Revoked, Weak: s.Weak}
		i := slices.IndexFunc(fk.Subkeys, func(v openpgp.ForeignSubkey) bool { return v.InCertificate && v.Fingerprint == s.Fingerprint })
		if i < 0 {
			return nil, nil, errors.New("a subkey of the certificate is not in the view of the exported key, so no plan is made")
		}
		sub.Form, sub.Created = fk.Subkeys[i].Form.String(), timeText(fk.Subkeys[i].Created)
		a.Subkeys = append(a.Subkeys, sub)
	}
	a.Counts = AdoptCounts{
		UserAttributes:    int64(plan.UserAttributes),
		AttributesLeftOut: int64(fk.UserAttributesLeftOut),
		DuplicatesDropped: int64(fk.DuplicatesDropped),
		UncountedClaims:   int64(fk.UncountedClaims),
	}
	for _, s := range fk.Subkeys {
		if !s.InCertificate {
			a.Counts.SubkeysLeftOut++
		}
	}
	for _, u := range b.UserIDs {
		if u.Revoked {
			a.Counts.UserIDsRevoked++
		}
	}
	for _, u := range fk.UserIDs {
		a.Counts.CertificationsByOthers += int64(u.Certifications)
	}
	sigs, err := adoptionSignatures(a, plan, place)
	if err != nil {
		return nil, nil, err
	}
	return a, sigs, nil
}

// contentOf is what a planned self-signature or direct-key signature says, as the plan shows it: the end, the key flags, the preferences and the dropped
// types, the marks, and the place (from 1, by the text) of the user ID that a new user ID takes its flags and preferences from.
func contentOf(p openpgp.PlannedSignature, place map[string]int) *AdoptContent {
	c := &AdoptContent{
		End: timeText(p.End), FlagsWritten: p.FlagsWritten, KeyFlags: int64(p.KeyFlags), FlagsTruncated: p.FlagsTruncated,
		SourceWeak: p.SourceWeak, SourceTied: p.SourceTied, Primary: p.Primary,
	}
	for _, pref := range p.Prefs {
		c.Prefs = append(c.Prefs, AdoptPref{Type: int64(pref.Type), Data: hex.EncodeToString(pref.Data)})
	}
	for _, d := range p.Dropped {
		c.Dropped = append(c.Dropped, int64(d))
	}
	if p.TemplateUserID != "" {
		c.Template = int64(place[p.TemplateUserID])
	}
	return c
}

// adoptionSignatures lists the planned signatures as the plan shows them.
func adoptionSignatures(a *Adoption, plan *openpgp.AdoptionPlan, place map[string]int) ([]AdoptSignature, error) {
	out := make([]AdoptSignature, 0, len(plan.Signatures))
	for i, p := range plan.Signatures {
		s := AdoptSignature{N: int64(i + 1), Key: a.Fingerprint, SigType: int64(p.Type), TBSSHA256: hex.EncodeToString(p.TBSSHA256[:])}
		switch p.Kind {
		case openpgp.PlannedSelfSignature, openpgp.PlannedUserIDRevocation:
			k := place[p.Subject]
			if k == 0 {
				return nil, errors.New("a planned signature names a user ID that is not in the plan, so no plan is made")
			}
			s.Subject = userIDWord(a.Label, k)
		default:
			s.Subject = a.Label
		}
		switch p.Kind {
		case openpgp.PlannedSelfSignature, openpgp.PlannedDirectKey:
			s.Kind = kindPrimarySelf
			s.Content = contentOf(p, place)
		case openpgp.PlannedUserIDRevocation:
			s.Kind, s.Reason = kindUserIDRevocation, reasonUserIDGone
		case openpgp.PlannedKeyRevocation:
			s.Kind, s.Reason = kindPrimaryRevocation, p.Reason.Text
		default:
			return nil, errors.New("a planned signature is of a kind that an adoption does not make, so no plan is made")
		}
		out = append(out, s)
	}
	return out, nil
}
