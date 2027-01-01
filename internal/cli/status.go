package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// statusSpec is the word status, for a personal bundle and for a company's bundle with a root on two root cards: what is due, from the bundle alone. It reads the bundle and nothing else: no
// key directory, no passphrase, no terminal, no network, no trace area. It writes nothing. The exit code is the highest finding.
var statusSpec = spec{
	name:  "status",
	usage: "show what a personal or a company's bundle says is due: the keys and their ends, open attempts and the history, and write nothing",
	run:   runStatus,

	secrets: opensNothing,
}

// nothingDueLine says only what status judged: it reads the history, and does not compare the wanted files with it.
const nothingDueLine = "nothing is due in the history; ritueel apply --plan-only compares the wanted files with it"

// proposedStatusArguments are the arguments that the page gives status and that are not built.
var proposedStatusArguments = []string{"cards", "keys", "certs", "ceremonies"}

// FindingRef is one entry of Result.Findings (the member "findings" of status): the level, the kind, a fixed name, and for a date the
// time and the whole days left, which are negative for a date that has passed.
type FindingRef struct {
	Level     string `json:"level"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	ExpiresAt string `json:"expires_at,omitempty"`
	DaysLeft  *int   `json:"days_left,omitempty"`
	Key       string `json:"key,omitempty"`
	// Object is what ends under the published key: delegations/NAME, ROOT/encryption or vouches/NAME.
	Object string `json:"object,omitempty"`
}

// ReasonNotPersonal is the reason of a status of a bundle that status does not judge: not personal, and not a
// company's with a root on two root cards.
const ReasonNotPersonal = "not-personal"

// notJudgedMessage is the line of that refusal.
const notJudgedMessage = "status judges a personal bundle, and a company's bundle whose root is made on two root cards; this bundle is neither: check history checks the records of any bundle"

// runStatus is status. A usage error is first and reads nothing. A bundle that status does not judge is refused (exit code 3, not-personal):
// no partial status is given, because none of the warnings of another bundle is built and an exit code 0 would be a false comfort.
func runStatus(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		for _, a := range proposedStatusArguments {
			if c.Args[0] == a {
				return nil, UsageError{Msg: "status " + a + " is proposed and not built; status takes no argument now"}
			}
		}
		return nil, UsageError{Msg: "status takes no argument; the bundle folder is given with --dir"}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		// The folder was opened to read it only; nothing was written, so a failed close loses nothing.
		_ = fsys.Close()
	}()
	r, err := status.Run(ctx, fsys, c.Env.Now())
	if errors.Is(err, status.ErrNotPersonal) {
		return &Result{ExitCode: ExitRefused, Reasons: []string{ReasonNotPersonal}, Message: notJudgedMessage}, nil
	}
	if err != nil {
		return nil, err
	}
	return statusResult(r), nil
}

// statusResult turns the judgement into the result: the exit code of the highest finding, the member roots (the one adopted key, as apply
// writes it), the member findings, the codes of the information in the member warnings, and the text.
func statusResult(r *status.Result) *Result {
	res := &Result{ExitCode: ExitOK}
	switch r.Highest() {
	case status.Notice:
		res.ExitCode = ExitNotice
	case status.Alert:
		res.ExitCode = ExitAlert
	case status.Critical:
		res.ExitCode = ExitCritical
	}
	findings := make([]FindingRef, 0, len(r.Findings))
	for _, f := range r.Findings {
		findings = append(findings, FindingRef{Level: string(f.Level), Kind: f.Kind, Name: f.Name, ExpiresAt: f.ExpiresAt, DaysLeft: f.DaysLeft, Key: f.Key, Object: f.Object})
	}
	res.Findings = &findings
	if k := r.Key; k != nil {
		root := RootRef{Label: k.Label, Store: "software", Test: k.Test, OpenPGPFingerprint: k.Fingerprint}
		if k.HasEnd {
			root.NotAfter = k.End.UTC().Format(time.RFC3339)
		}
		res.Roots = []RootRef{root}
	}
	if len(r.MainKeys) > 0 {
		mainKeyRefs(r, res)
	}
	if r.Company != nil {
		res.Roots = companyRoots(r.Company)
	}
	for _, i := range r.Info {
		res.Warnings = append(res.Warnings, i.Code)
	}
	res.Text = statusText(r)
	return res
}

// maxClosedLines is the most closed attempts that status.go prints, and maxReasonBytes the longest reason of one: a closing record that was made by
// hand can hold a longer reason, and each record gets a line.
const (
	maxClosedLines = 16
	maxReasonBytes = 200
)

// closedSetWords are the fixed words of the line of a closed attempt whose closing record lists a trust set of the stopped run: it stands in the bundle and is not in
// use, its certificate holds signatures that the real key made, ritueel does not use it, and it is not to be imported into an OpenPGP program; a later change makes its
// own certificate. The name of the set is escaped.
func closedSetWords(set string) string {
	return "a trust set that the closing record lists stands in trust/" + jsonset.EscapeExact(set) + " and is not in use: its certificate may hold signatures that the real key made, ritueel does not use it, and it is not to be imported into an OpenPGP program, a later change makes its own"
}

// closedBirthSetWords are the words of closedSetWords for the set of a stopped birth of main keys, which is a part of a set of several keys.
func closedBirthSetWords(set string, noEarlierKey bool) string {
	words := "files of a trust set that the closing record lists stand in trust/" + jsonset.EscapeExact(set) + " and are not in use: a birth of new main keys that stopped left them, ritueel does not use them, and none is to be imported into an OpenPGP program or published"
	if noEarlierKey {
		return words
	}
	return words + ", also not a certificate of the adopted key"
}

// closedBirthDue is the line of what a closed birth of main keys leaves to be done.
const closedBirthDue = "a root card may hold a key of a stopped birth of new main keys; a later birth on that card deletes it first"

// cutReason cuts a reason to maxReasonBytes at a character boundary, with a fixed mark that it was cut.
func cutReason(reason string) string {
	if len(reason) <= maxReasonBytes {
		return reason
	}
	end := maxReasonBytes
	for end > 0 && !utf8.RuneStart(reason[end]) {
		end--
	}
	return reason[:end] + " (cut)"
}

// maxCeremonyLines is the most completed ceremonies of the key that status prints, the newest ones.
const maxCeremonyLines = 16

// subkeyLine is a subkey of the certificate in fixed words: its fingerprint, what it may do, when it was made and when it ends, or that it is revoked.
func subkeyLine(s personalstate.Subkey) string {
	may := "its certificate says no use"
	if len(s.Capabilities) > 0 {
		may = strings.Join(s.Capabilities, " and ")
	}
	end := "states no end"
	if s.HasEnd {
		end = "ends " + s.End.Format(time.RFC3339)
	}
	line := fmt.Sprintf("%s: %s, made %s, %s", s.Fingerprint, may, s.Created.Format(time.RFC3339), end)
	if s.Revoked {
		line += ", revoked"
	}
	return line
}

// writeLost writes what is left to do about the cards whose subkeys were revoked.
func writeLost(b *strings.Builder, cards []status.Lost) {
	for i, l := range cards {
		if i == maxClosedLines {
			fmt.Fprintf(b, "and %d more revoked cards\n", len(cards)-maxClosedLines)
			break
		}
		revoked := "its subkeys are revoked"
		if l.Live {
			revoked = "a subkey of it is revoked, another one is still valid"
		}
		fmt.Fprintf(b, "card with serial %s: %s, and ritueel writes nothing more to it; a new card needs a new card file and new delegation names\n", jsonset.Escape(l.Serial), revoked)
		if l.HoldsKey {
			b.WriteString("  it was loaded with the current encryption key, which is not revoked: raise encryption_generation in the root file to make a new one\n")
		}
		if l.Card == "" {
			continue
		}
		fmt.Fprintf(b, "  the card file %s still has its serial: keep it or take it out; apply does not use it\n", jsonset.Escape(l.Card))
		if len(l.Delegations) > 0 {
			fmt.Fprintf(b, "  these delegations still name it, and nothing is made for them: %s; take them out, and write new ones for the new card\n", jsonset.Escape(strings.Join(l.Delegations, ", ")))
		}
	}
}

// statusText is the lines for a person: the facts of the verified state, the findings highest first, and the information. Every word
// that came from the bundle is escaped; the rest is fixed.
func statusText(r *status.Result) string {
	var b strings.Builder
	writeCompany(&b, r.Company)
	if k := r.Key; k != nil {
		if len(r.MainKeys) > 0 {
			writeMainKeys(&b, r.MainKeys, r.CloudKeys, k.Test)
		} else {
			fmt.Fprintf(&b, "key %s: software key, fingerprint %s\n", k.Label, k.Fingerprint)
			if k.Test {
				b.WriteString("  this is a TEST key (TEST ONLY): never rely on it and never publish it\n")
			}
			end := "the certificate states no end"
			if k.HasEnd {
				end = "ends " + k.End.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "  made %s, %s\n", k.Created.UTC().Format(time.RFC3339), end)
			for _, u := range k.UserIDs {
				fmt.Fprintf(&b, "  user ID: %s\n", jsonset.Escape(u))
			}
			for _, s := range k.Subkeys {
				fmt.Fprintf(&b, "  subkey %s\n", subkeyLine(s))
			}
		}
		// one ceremony is the adoption, which the lines above are; from the second on, each is named with the trust set that it wrote
		if n := len(k.Ceremonies); n > 1 {
			first := max(0, n-maxCeremonyLines)
			if first > 0 {
				fmt.Fprintf(&b, "  %d older ceremonies\n", first)
			}
			for i, c := range k.Ceremonies[first:] {
				use := ""
				if first+i == n-1 {
					use = ", the one in use"
				}
				fmt.Fprintf(&b, "  ceremony %s: %s, trust set %s%s\n", jsonset.EscapeExact(c.Folder), c.Words(), jsonset.EscapeExact(c.Dir), use)
			}
		}
	}
	if h := r.History; h != nil {
		line := fmt.Sprintf("history: %d ceremony records", h.Records)
		if h.EndEight != "" {
			line += ", end " + h.EndEight
		}
		b.WriteString(line + "\n")
	}
	for i, c := range r.Closed {
		if i == maxClosedLines {
			fmt.Fprintf(&b, "and %d more closed attempts\n", len(r.Closed)-maxClosedLines)
			break
		}
		if c.Set != "" {
			// the fixed words come before the reason, so that a reason cannot pose as them; the closed set is not trust, and its certificate holds real signatures
			words := closedSetWords(c.Set)
			if c.Birth {
				words = closedBirthSetWords(c.Set, r.NoEarlierKey)
			}
			if r.Company != nil {
				words = closedCompanySetWords(c.Set)
			}
			fmt.Fprintf(&b, "closed attempt: %s, %s, reason: %s\n", jsonset.Escape(c.Ceremony), words, jsonset.Escape(cutReason(c.Reason)))
			continue
		}
		fmt.Fprintf(&b, "closed attempt: %s, reason: %s\n", jsonset.Escape(c.Ceremony), jsonset.Escape(cutReason(c.Reason)))
	}
	if r.Company == nil && slices.ContainsFunc(r.Closed, func(c status.Closed) bool { return c.Due }) {
		b.WriteString(closedBirthDue + "\n")
	}
	for i, w := range r.Waiting {
		if i == maxClosedLines {
			fmt.Fprintf(&b, "and %d more set-ups of cards that wait\n", len(r.Waiting)-maxClosedLines)
			break
		}
		next := "the card may have its old Admin PIN or the one in the sealed file, and ritueel apply tries to finish it: read what it says"
		if w.Two {
			next = "two sealed files wait, so the card may have either PIN: raise admin_pin_generation in its card file"
		}
		fmt.Fprintf(&b, "set-up of the card %s, serial %s, waits to be finished: %s\n", jsonset.Escape(w.Card), jsonset.Escape(w.Serial), next)
	}
	for i, c := range r.Cards {
		if i == maxClosedLines {
			fmt.Fprintf(&b, "and %d more cards\n", len(r.Cards)-maxClosedLines)
			break
		}
		says := "has the current encryption key, as the history records it"
		if c.Waits {
			says = "has no load of the current encryption key on this set-up recorded"
		}
		fmt.Fprintf(&b, "card %s, serial %s, %s\n", jsonset.Escape(c.Card), jsonset.Escape(c.Serial), says)
	}
	writeLost(&b, r.Lost)
	if r.Software {
		b.WriteString(softwareNotBuilt + "\n")
	}
	if rc := r.Restore; rc != nil {
		fmt.Fprintf(&b, "restore check: the newest report file that counts finished %s; a report file is a note in the bundle, and it does not show that a copy is good\n", rc.FinishedAt.UTC().Format(time.RFC3339))
	}
	writeDue(&b, r)
	waits := slices.ContainsFunc(r.Info, func(i status.Info) bool {
		return i.Code == status.InfoRenewalDue || i.Code == status.InfoRootKeyNotMade
	})
	// a bundle that waits for its first keys has nothing to compare: its information line says what comes
	bornToCome := r.NoEarlierKey && slices.ContainsFunc(r.Info, func(i status.Info) bool { return i.Code == status.InfoNoAdoption })
	if !bornToCome && len(r.Findings) == 0 && dueNothing(r.Due) && len(leftStandbys(r.MainKeys)) == 0 && oldWithoutNew(r.MainKeys) == nil && !waits && !slices.ContainsFunc(r.Cards, func(c status.CardKey) bool { return c.Waits }) &&
		!slices.ContainsFunc(r.Lost, func(l status.Lost) bool { return l.HoldsKey || len(l.Delegations) > 0 }) && (r.Company == nil || r.Company.State.Made) {
		b.WriteString(nothingDueLine + "\n")
	}
	for _, f := range r.Findings {
		words := ""
		if r.Company != nil {
			words = companyFindingWords(f, r.Company)
		}
		if words == "" && r.NoEarlierKey {
			words = noEarlierKeyWords(f.Name)
		}
		if words == "" {
			words = findingWords(f)
		}
		what := string(f.Kind)
		if what != f.Name { // such as the finding root-set, whose kind is the same word
			what += " " + f.Name
		}
		fmt.Fprintf(&b, "%s: %s: %s\n", f.Level, what, words)
	}
	if len(r.Info) > 0 {
		b.WriteString("information:\n")
		for _, i := range r.Info {
			words := ""
			if r.Software && i.Code == status.InfoNoAdoption {
				words = softwareNoKeyWords
			} else if r.NoEarlierKey {
				words = noEarlierKeyWords(i.Code)
			}
			if words == "" {
				words = infoWords(i)
			}
			fmt.Fprintf(&b, "  %s\n", words)
		}
	}
	return b.String()
}

// softwareNoKeyWords are the words for a key for software before its birth.
const softwareNoKeyWords = "this bundle of a key for software holds no main key yet: its two are made on the two root cards"

// softwareNotBuilt says what a key for software does not have yet, on a line of its own after its keys.
const softwareNotBuilt = "replacing or revoking a main key of a key for software is not built yet"

// noEarlierKeyWords are the words of a finding or of an information line for a person who had no key before (record 0027), and "" for one whose words
// are those of every bundle. Nothing of such a bundle was adopted, so its words speak of the main keys.
func noEarlierKeyWords(name string) string {
	switch name {
	case status.InfoNoAdoption:
		return "this personal bundle holds no main key yet: its first two are made on the two root cards, and ritueel without a command says how to go on"
	case status.NameKeyUnverified:
		return "the files of the main keys could not be read, or do not agree with the record that lists them, so nothing of the keys is shown"
	case status.NameClockBefore:
		return "the clock of this machine is before the birth of the main keys, so no date can be judged; set the clock"
	}
	return ""
}

// daysWords says the days of a finding with a date.
func daysWords(f status.Finding) string {
	switch {
	case f.DaysLeft == nil:
		return ""
	case *f.DaysLeft < 0:
		return fmt.Sprintf(", %d days ago", -*f.DaysLeft)
	}
	return fmt.Sprintf(", %d days left", *f.DaysLeft)
}

// findingWords says a finding in fixed words, with its date.
func findingWords(f status.Finding) string {
	days := daysWords(f)
	if w := publishedWords(f, days); f.Published && w != "" {
		return w
	}
	if w := renewalWords(f, days); w != "" {
		return w
	}
	switch {
	case f.Kind == status.KindHistory && f.Name == status.NameOrder:
		return "the order of the records and of the trust sets cannot be settled; nothing of the key is shown"
	case f.Kind == status.KindHistory && f.Name == status.NameFilesStand:
		return "a root file or a trust set stands that no ceremony record lists"
	case f.Kind == status.KindHistory && f.Name == status.NameHistoryTooLong:
		return "the history of this bundle holds more completed ceremonies than this version reads, so nothing of the key is shown; nothing is damaged, and this version cannot go on with the bundle"
	case f.Kind == status.KindHistory:
		return "the history does not hold, and nothing of the key is shown; check history says what is wrong"
	case f.Kind == status.KindAttempt && f.SetupCard != "":
		return "the set-up of the card " + jsonset.Escape(f.SetupCard) + " was started and no record settles it; the card may have its old Admin PIN or a new one; close it with ritueel close"
	case f.Kind == status.KindAttempt && f.LoadCard != "":
		return "a load of the encryption key on the card " + jsonset.Escape(f.LoadCard) + " was started and no record settles it; the card may hold the new key, the old one or none; close it with ritueel close"
	case f.Name == status.NameEncryptionKeyNotInCertificate:
		return "the current encryption key, by the name of its backup, is not an encryption subkey of the certificate of the newest trust set, so no card takes it; look at the history of the bundle's repository"
	case f.Kind == status.KindAttempt:
		return "an attempt was started and no record settles it; it may mean a signature that was made and never recorded"
	}
	switch f.Name {
	case status.NameKeyUnverified:
		return "the files of the adopted key could not be read, or do not agree with the record that lists them, so nothing of the key is shown"
	case status.NameKeyNotJudged:
		return "the bundle holds a completed ceremony whose key this status does not judge (a test root, or a kind that is not built)"
	case status.NameClockBefore:
		return "the clock of this machine is before the adoption of the key, so no date can be judged; set the clock"
	case status.NameDrillsUnreadable:
		return "the restore reports in drills/ cannot be read, so status cannot say when a copy was last checked"
	case status.NameKeyEnded:
		return "the adopted key ended on " + f.ExpiresAt + days
	case status.NameKeyEnds:
		return "the adopted key ends on " + f.ExpiresAt + days
	case status.NameKeyNoEnd:
		return "the certificate of the adopted key states no end, and an adopted key always has one"
	case status.NameKeyRevoked:
		return "the certificate of the adopted key is revoked"
	case status.NameAdoptedKeyEnded:
		return "the adopted key ended on " + f.ExpiresAt + days
	case status.NameAdoptedKeyEnds:
		return "the adopted key ends on " + f.ExpiresAt + days
	case status.NameAdoptedKeyNoEnd:
		return "the certificate of the adopted key states no end, and a main key always has one"
	case status.NameAdoptedKeyRevoked:
		return "the certificate of the adopted key is revoked"
	case status.NameStandbyKeyEnded:
		return "a standby key ended on " + f.ExpiresAt + days + standbyExtensionWords
	case status.NameStandbyKeyEnds:
		return "a standby key ends on " + f.ExpiresAt + days + standbyExtensionWords
	case status.NameStandbyKeyNoEnd:
		return "the certificate of a standby key states no end, and a main key always has one"
	case status.NameStandbyKeyRevoked:
		return "the certificate of a standby key is revoked"
	case status.NameReplacedKeyEnded:
		return "the main key that your new main keys replace ended on " + f.ExpiresAt + days
	case status.NameReplacedKeyEnds:
		return "the main key that your new main keys replace ends on " + f.ExpiresAt + days
	case status.NameReplacedKeyNoEnd:
		return "the certificate of the main key that your new main keys replace states no end, and a main key always has one"
	case status.NameFormerKeyRevoked:
		which := "a former key"
		if f.Key != "" {
			which = "the former key " + jsonset.Escape(f.Key)
		}
		return "the certificate of " + which + ", which was published, is revoked, and not everything is bound under the published key"
	case status.NameStandbyDue:
		return "a new standby is due: no standby key that is not revoked stands behind the published key"
	case status.NameDrillOld:
		return "the newest restore report that counts is older than 13 months; it was due on " + f.ExpiresAt + days
	case status.NameDrillMissing:
		return "no restore report counts, and 13 months have passed since the adoption; it was due on " + f.ExpiresAt + days
	case status.NameDrillFailed:
		return "the last restore check in the bundle did not pass"
	}
	return "see the name"
}

// standbyExtensionWords say who can give a standby key a later end (record 0008, rule 39).
const standbyExtensionWords = "; only its own card can extend it: bring the standby's card home once and run ritueel apply --with CARD (record 0008, rule 39)"

// renewCommand is what renews what ends under the published key.
const renewCommand = "ritueel apply renews it, with the root card of the published key"

// renewKeyFileCommand is what renews what ends under the adopted key while there is no published one.
const renewKeyFileCommand = "ritueel apply --key-dir DIR renews it, with the key file of the adopted key"

// renewalWords says a finding of what ends under the published key; "" for every other finding.
func renewalWords(f status.Finding, days string) string {
	what := ""
	switch f.Name {
	case status.NameSubkeyEnds, status.NameSubkeyEnded:
		what = "the subkey of " + f.Object
	case status.NameEncryptionKeyEnds, status.NameEncryptionKeyEnded:
		what = "the encryption subkey"
	case status.NameStandbyCertificationEnds, status.NameStandbyCertificationEnded:
		what = "the certification of the standby key (" + f.Object + ")"
	default:
		return ""
	}
	ends := " ends on "
	switch f.Name {
	case status.NameSubkeyEnded, status.NameEncryptionKeyEnded, status.NameStandbyCertificationEnded:
		ends = " ended on "
	}
	next := renewCommand
	if !f.Published {
		next = renewKeyFileCommand
	}
	switch f.NotRenewed {
	case "":
	case status.NotRenewedRequest:
		next = "ritueel apply does not renew it: the key was made elsewhere, and its maker has to send a new request, which this version cannot take yet"
	default:
		next = "ritueel apply does not renew it: no ceremony record says for which delegation it was bound"
	}
	return what + ends + f.ExpiresAt + days + "; " + next
}

// infoWords says an information line in fixed words.
func infoWords(i status.Info) string {
	switch i.Code {
	case status.InfoRenewalDue:
		if i.From != "" {
			return "a renewal is due from " + i.From + ": the first to end is " + jsonset.Escape(i.Object) + ", on " + i.At + "; run ritueel apply --plan-only to see what it takes"
		}
		run := "run ritueel apply with the root card of the published key"
		if i.KeyFile {
			run = "run ritueel apply --key-dir DIR with the key file of the adopted key"
		}
		return "a renewal is due: the first to end is " + jsonset.EscapeExact(i.Object) + " on " + i.At + "; " + run + " (ritueel apply --plan-only shows what it takes; until the last month, a card step that needs no root card goes first)"
	case status.InfoStandbyVisit:
		return "only its own card can extend your standby key, whose end is " + i.At + ": bring the standby's card home once and run ritueel apply --with " +
			jsonset.EscapeExact(i.Object) + " (record 0008, rule 39)"
	case status.InfoRenewalNotJudged:
		if i.KeyFile {
			return "the wanted files could not be judged, so status warns of every subkey that was added to the adopted key; ritueel apply --plan-only says why"
		}
		return "the wanted files could not be judged, so status warns of every subkey of the published key; ritueel apply --plan-only says why"
	case status.InfoNoAdoption:
		return "this personal bundle has no completed adoption of a key yet"
	case status.InfoNoRestoreCheck:
		return "no restore report counts yet; the first is due 13 months after the adoption"
	case status.InfoDrillsNotReports:
		return fmt.Sprintf("%d files in drills/ are not valid restore reports", i.Count)
	case status.InfoDrillsNotRead:
		return fmt.Sprintf("%d more names of restore reports in drills/ were not read", i.Count)
	case status.InfoHistoryNotices:
		if i.Count == 1 {
			return "check history has 1 notice: run it to see it"
		}
		return fmt.Sprintf("check history has %d notices: run it to see them", i.Count)
	}
	if w := companyInfoWords(i); w != "" {
		return w
	}
	return i.Code
}
