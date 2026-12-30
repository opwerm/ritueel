package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
)

// What close does with a stopped birth of a company's root. The closing record lists the sealed file of each card that stands and each file that the
// run left under roots/ and in its trust set, so that the check of the history takes the bundle. A file that no run of the plan could have written
// is a refusal with nothing written. The rest is as for a birth of main keys (close_birth.go).

// companyLeft is what a stopped birth of a company's root left in the bundle.
type companyLeft struct {
	// sealed is what stands of the sealed file of each card, in the order of the keys of the plan.
	sealed []*sealedState
	// left are the files under roots/ and in the trust set.
	left *birthLeft
}

func (c *companyLeft) same(o *companyLeft) bool {
	return c.left.same(o.left) && slices.EqualFunc(c.sealed, o.sealed, (*sealedState).same)
}

// refs are the files that the closing record lists, in the order of their paths, never nil.
func (c *companyLeft) refs() []files.FileRef {
	out := append([]files.FileRef{}, c.left.files...)
	for _, s := range c.sealed {
		out = append(out, s.refs()...)
	}
	slices.SortFunc(out, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// standingCompany looks for what the stopped run of the birth of a company's root left. rep is the report of the history.
func standingCompany(fsys fsx.FS, st *history.State, rep *history.Report, plan *files.Plan) (*companyLeft, error) {
	b := plan.CompanyBirth
	labels := companyLabels(b)
	left, err := standingFiles(fsys, st, b, labels[:], plan.TrustSequence)
	if err != nil {
		return nil, err
	}
	if err := refuseOutsideFiles(fsys, left.files); err != nil {
		return nil, err
	}
	if err := refuseOtherPair(fsys, b, left.files); err != nil {
		return nil, err
	}
	out := &companyLeft{left: left}
	for _, k := range b.Keys {
		sealed, err := standingSealedCard(fsys, rep, k.Card, nil)
		if err != nil {
			return nil, err
		}
		out.sealed = append(out.sealed, sealed)
	}
	return out, nil
}

// refuseOutsideFiles refuses a bundle whose top folder holds a file that is kept apart from the bundle, of a key whose root.json the closing record
// would list: the check of the history looks for such a file from the close on. In the folders of the labels such a file is refused as every file
// that no run writes.
func refuseOutsideFiles(fsys fsx.FS, left []files.FileRef) error {
	for _, a := range left {
		if !strings.HasSuffix(a.Path, "/"+files.RootJSONFile) {
			continue
		}
		data, err := fsx.ReadFile(fsys, a.Path)
		if err != nil {
			return fmt.Errorf("the file %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(a.Path), err)
		}
		r, err := files.ReadRootJSON(data)
		if err != nil || !r.CompanyOnCard() && !r.CompanyInCloud() {
			continue // it is listed as it is, and nothing names a file by it
		}
		names := []string{r.X509SPKISHA256 + ".removal.jws"}
		if !r.CertificateOnly {
			names = append(names, r.OpenPGPFingerprint+".compromised.asc", r.OpenPGPFingerprint+".superseded.asc")
		}
		for _, name := range names {
			if _, err := fsx.ReadFile(fsys, name); !errors.Is(err, fs.ErrNotExist) {
				return refused(ReasonHistory, "the bundle holds %s, which is revocation material and is never kept in a bundle, so the check of the history would refuse it after the close: "+
					"move it out of the bundle, keep it and close again", jsonset.EscapeExact(name))
			}
		}
	}
	return nil
}

// companyRefusal is the refusal of close that says more than the generic one, for a history that does not hold while the attempt of a company's birth
// is open: a sealed file whose name does not fit its bytes, or more than one of a card. It is nil when there is nothing more to say.
func companyRefusal(fsys fsx.FS, insp *history.Inspection, name string) error {
	if !slices.Contains(insp.Unfinished, name) {
		return nil
	}
	f, err := readCloseFacts(fsys, name)
	if err != nil || f.plan.CompanyBirth == nil {
		return nil
	}
	var unfit []string
	for _, k := range f.plan.CompanyBirth.Keys {
		sealed, err := standingSealedCard(fsys, insp.Report, k.Card, nil)
		if err != nil {
			return err
		}
		for _, path := range sealed.unfit {
			unfit = append(unfit, jsonset.EscapeExact(path))
		}
	}
	if len(unfit) == 0 {
		return nil
	}
	return refused(ReasonHistory, "these files do not fit their names: %s. Each is damaged or was changed, and no record can list it, so close does not settle the attempt. "+
		"A card keeps the PUK and the management key of its answer, so nothing is lost with such a file: move it out of the bundle, keep it and close again",
		strings.Join(unfit, ", "))
}

// refuseWhileOpenCompany is [refuseWhileOpen] for a company that makes its root on cards: close settles the attempt of such a birth whatever its run
// left, so the words make no exception.
func refuseWhileOpenCompany(st *history.State) error {
	if st == nil || len(st.Unfinished) == 0 {
		return nil
	}
	return &RefusedError{
		Reasons: []string{ReasonUnfinishedCeremony},
		Msg: "an attempt is open in " + openFoldersText(st) + ": the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed " +
			"with ritueel close, the name of that folder and --reason, and the closing record lists what the stopped run left; nothing was written",
	}
}

// sealedStanding is the number of sealed files of the stopped run that stand.
func (f *closeFacts) sealedStanding() int {
	n := 0
	for _, s := range f.company.sealed {
		n += len(s.refs())
	}
	return n
}

// keysPossible says that the disk shows that the stopped run may have made or deleted a key: the sealed files of both
// cards stand, which the run writes before it changes a key, or its journal of births holds a line. It chooses the
// words only: the next plan looks at every planned slot.
func (f *closeFacts) keysPossible() bool {
	return f.sealedStanding() == len(f.company.sealed) || len(f.births) > 0 || f.birthsCut
}

// companyLines are the lines of close for a stopped birth of a company's root: what stands on each card, what each card holds, the signatures, the
// files that were left and the files of the folder outside the bundle.
func (f *closeFacts) companyLines() []string {
	b, esc := f.plan.CompanyBirth, jsonset.EscapeExact
	first, second := b.Keys[0], b.Keys[1]
	lines := []string{fmt.Sprintf("the attempt is of the birth of a company's root: the keys %s and %s, in row %d of the cards %s and %s",
		esc(first.Label), esc(second.Label), first.Row, esc(first.Card), esc(second.Card))}
	born, gone, proven := map[string]string{}, map[string]string{}, map[string]bool{}
	for _, raw := range f.births {
		switch line, err := files.ReadBirthLine(raw); {
		case err != nil:
		case line.Purpose == files.PurposeHalfBornDeleted:
			gone[line.Place] = line.PublicKeySHA256
		case line.Purpose == files.PurposeRecoveryProven:
			proven[line.Label] = true
		default:
			born[line.Label+" "+line.Purpose] = line.PublicKeySHA256
		}
	}
	possible := f.keysPossible()
	if !possible {
		stands := "none"
		if f.sealedStanding() > 0 {
			stands = "one"
		}
		lines = append(lines, "a key is made only after the sealed files of both cards are written, and "+stands+" of them stands, "+
			"so no key was made unless such a file was taken away since; the next plan looks at the slots")
	}
	// what the plan of the attempt was to delete stands whatever the attempt did
	for _, k := range b.Keys {
		on := fmt.Sprintf("of the card %s, serial %s", esc(k.Card), esc(k.Serial))
		for _, h := range companyHalfBorn(k) {
			if digest, ok := gone[k.Serial+"/"+h.target.Slot]; ok {
				lines = append(lines, fmt.Sprintf("the key %s of an earlier stopped birth was deleted from slot %s %s %s",
					esc(h.target.HalfBorn.Label), esc(h.target.Slot), on, digest))
			} else {
				lines = append(lines, fmt.Sprintf("the key %s of an earlier stopped birth may still be in slot %s %s: the journal has no line for its delete",
					esc(h.target.HalfBorn.Label), esc(h.target.Slot), on))
			}
		}
		if possible {
			for _, s := range []struct{ purpose, slot string }{{purposeX509Root, k.Slots.X509Root},
				{port.PurposeOpenPGPPrimary, k.Slots.OpenPGPPrimary}, {port.PurposeBackupRecovery, k.Slots.BackupRecovery}} {
				if s.slot == "" {
					continue
				}
				what := fmt.Sprintf("the %s of the label %s", companyKind(s.purpose), esc(k.Label))
				digest := born[k.Label+" "+s.purpose]
				switch {
				case digest == "":
					lines = append(lines, fmt.Sprintf("%s may exist in slot %s %s: public key not read; the slot may hold only the certificate that marks it, with no key, or nothing",
						what, esc(s.slot), on))
					continue
				case s.purpose == port.PurposeBackupRecovery && proven[k.Label]:
					digest += ", proven to agree"
				case s.purpose == port.PurposeBackupRecovery:
					digest += ", not proven to agree"
				}
				lines = append(lines, fmt.Sprintf("%s exists in slot %s %s: public key SHA-256 %s", what, esc(s.slot), on, digest))
			}
		}
	}
	for i, k := range b.Keys {
		from := "its answer "
		var path string
		if k.Sealed != nil {
			from, path = "the sealed file of its adoption ", k.Sealed.Path
		} else {
			path = k.Answer.Path
		}
		holds := fmt.Sprintf("the card %s: its PIN was not changed, and it has the PUK and the management key of %s%s", esc(k.Card), from, esc(path))
		sealed := f.company.sealed[i].file
		switch {
		case sealed == nil:
			holds += "; no sealed file of this birth for this card stands in sealed/cards/, so the closing record lists none for it"
		case sealed.damaged:
			holds += "; the closing record lists " + esc(sealed.ref.Path) + ", which does not have the form of a sealed file: ritueel cannot open it"
		default:
			holds += "; the closing record lists " + esc(sealed.ref.Path) + ", which holds the same two, sealed again under the passphrase that was typed for this card"
		}
		lines = append(lines, holds)
	}
	lines = append(lines, fmt.Sprintf("the journal of signatures lists %d of the %d signatures of the plan", len(f.signs), len(f.plan.Signatures)))
	for _, l := range f.signs {
		lines = append(lines, "  "+string(l))
	}
	all := len(f.signs) >= len(f.plan.Signatures)
	if !all && f.keysPossible() {
		lines = append(lines, "each signature of the plan after the last line may have been made too")
	}
	if f.birthsCut || f.signsCut {
		lines = append(lines, "the last line of a journal was cut and is not counted")
	}
	lines = append(lines, "which act was under way when the run stopped is not on disk: nothing here says that a key or a signature does not exist")
	// the papers are typed back before the attempt is opened, so an attempt says that sheets were written
	if companyRecovery(b) {
		lines = append(lines, sheetsWords)
	}
	if refs := f.company.left.files; len(refs) == 0 {
		lines = append(lines, "no finished file of the stopped run stands under roots/ or trust/")
	} else {
		lines = append(lines, "the closing record lists the files that the stopped run left under roots/ and trust/; they stay in the bundle, they are not trust, "+
			"and their certificates are not to be imported or published:")
		for _, a := range refs {
			lines = append(lines, fmt.Sprintf("  %s, digest %s", esc(a.Path), a.SHA256))
		}
	}
	lines = append(lines, "nothing of this attempt is published", "this birth cannot be finished: what it did not write is lost")
	return append(lines, f.companyOutsideLines(all, born)...)
}

// companyOutsideLines say what may stand in the folder outside the bundle. all is true when the journal lists every signature, which is when the run
// could have written there.
func (f *closeFacts) companyOutsideLines(all bool, born map[string]string) []string {
	// a pair that was taken over is the holder's file: close never says to delete it
	var taken []string
	none, never := "no revocation file and no removal authorisation", "never publish them and never import them with gpg"
	if f.plan.CompanyBirth.CertificateOnly {
		none, never = "no removal authorisation", "never publish them"
	}
	if f.plan.CompanyBirth.TakesSoftwarePair() {
		taken = []string{"this birth took over your recovery pair in software: " + takenNextWords}
	}
	if !all {
		return append([]string{"the run writes into the folder of --revocation-dir only after every signature, and the journal does not list every one: " +
			none + " of this run is there to be kept"}, taken...)
	}
	esc := jsonset.EscapeExact
	lines := []string{
		"the folder that the run was given with --revocation-dir may hold " + companyOutsideWords(f.plan.CompanyBirth) + " of these keys, " +
			"and temporary files whose names start with " + fsx.TempPrefix + "; it is outside the bundle, and this command did not look there",
		"they can have these names:",
	}
	prints := f.signerNames()
	for _, k := range f.plan.CompanyBirth.Keys {
		lines = append(lines, "  "+esc(born[k.Label+" "+purposeX509Root])+".removal.jws")
		for _, r := range f.plan.CompanyBirth.Reasons {
			lines = append(lines, "  "+esc(prints[k.Label])+"."+esc(r)+".asc")
		}
	}
	lines = append(lines, never,
		"keep them while these keys are on their cards; after the keys are deleted the files are worthless and may be thrown away")
	if companyRecovery(f.plan.CompanyBirth) && taken == nil {
		lines = append(lines, "the folder may also hold the backup recovery pair in software of this run: "+softwareMaybeWords)
	}
	return append(lines, taken...)
}

// companyWayOn says what the next apply does after the close of a company's birth.
func (f *closeFacts) companyWayOn() []string {
	lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
	lines = append(lines, "the next ritueel apply plans a new birth, which first deletes the keys of stopped births that may still be on the cards, after you confirm it")
	if slices.ContainsFunc(f.company.left.files, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, rootsDir+"/") }) {
		lines = append(lines, "the files under roots/ stay and nothing there is replaced: give both keys new labels in root_keys of ritueel.yaml")
	} else {
		lines = append(lines, "the labels in root_keys of ritueel.yaml can stay as they are")
	}
	return append(lines,
		"the next birth uses the same answers with the card secrets: keep them until a birth has its record",
		"give the next birth an empty folder for --revocation-dir, and keep the files of this one apart",
		"do not delete anything by hand, on a card, in the bundle or in a folder")
}
