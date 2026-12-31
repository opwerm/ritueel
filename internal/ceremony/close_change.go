package ceremony

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalset"
)

// What close does with the trust set that the stopped run of a change of the adopted key left. The set was written whole, or it stands under a temporary
// name that nothing reads (record 0006, rule 45), so a set that stands is one whole folder with the certificate that holds every new signature. The
// closing record lists its two files: it is then a closed set, which is not trust, which no ceremony follows, and whose number is never used again.

// closedSet is the trust set that a closing record lists: the name of its folder in trust/ and its two files, in path order.
type closedSet struct {
	name  string
	files []files.FileRef
}

// refs are the files that the closing record lists: none, and never nil, when no set stands.
func (s *closedSet) refs() []files.FileRef {
	if s == nil {
		return []files.FileRef{}
	}
	return slices.Clone(s.files)
}

// standingSet looks for the trust set that the stopped run of a change left, by the number that its plan names, among the sets that no record lists. It is
// nil when none stands. Anything that a run of the plan could not have written is a refusal ([ReasonSetStands]) with nothing listed: more than one set of
// that number, a set with no number or another one, a folder that is not the two files of a personal set of the key of the plan or whose name is not made
// from the digest of its certificate, and a set although the journal does not show every signature of the plan, which is written before the set.
func standingSet(fsys fsx.FS, st *history.State, f *closeFacts) (*closedSet, error) {
	odd := func(format string, args ...any) error {
		return refused(ReasonSetStands, "a trust set stands that no record lists, and close does not list it: "+format+"; ritueel check history says what stands", args...)
	}
	if len(st.Unlisted) == 0 {
		return nil, nil
	}
	if f.plan.TrustSequence == nil || f.plan.Root == nil && f.plan.CompanyRetire == nil {
		return nil, odd("the plan of the ceremony names no trust set")
	}
	want := *f.plan.TrustSequence
	for _, u := range st.Unlisted {
		if u.Number != want {
			return nil, odd("trust/%s has another number than the one that the plan names, %d", jsonset.EscapeExact(u.Name), want)
		}
	}
	if len(st.Unlisted) > 1 {
		return nil, odd("%d folders have the number %d that the plan names, and a run writes one", len(st.Unlisted), want)
	}
	name := st.Unlisted[0].Name
	dir := trustDir + "/" + name
	if r := f.plan.CompanyRetire; r != nil {
		return standingCompanySet(fsys, name, f, r.SetFiles(), r.CertificateOnly)
	}
	if f.renewsCompany() {
		return standingCompanySet(fsys, name, f, f.plan.Renewal.SetFiles(), f.plan.Renewal.CertificateOnly)
	}
	if f.severalKeys() {
		if len(f.signs) != len(f.plan.Signatures) || f.signsCut {
			return nil, odd("the journal of signatures does not list every signature of the plan, and a run writes its trust set after them")
		}
		published := f.plan.Root.OpenPGP
		if k := f.plan.ChangesSubkeys(); k != nil {
			published = k.Published // the plan may be of the adopted key, beside the published one
		}
		var refs []files.FileRef
		var err error
		if standbyOnly(f.plan.Renewal, f.plan.Root) { // the key of the plan signed, and it is not the published one
			refs, err = checkVisitSet(fsys, dir, want, f.plan.Renewal, published, st.Chain)
		} else {
			refs, err = rootCloseSet(fsys, dir, want, published, st.Chain)
		}
		if err != nil {
			return nil, odd("trust/%s is not a whole trust set of the main keys: %s", jsonset.EscapeExact(name), causeText(err))
		}
		return &closedSet{name: name, files: refs}, nil
	}
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", jsonset.EscapeExact(dir), err)
	}
	fp, ok := personalset.Shape(ents)
	if !ok || fp != f.plan.Root.OpenPGP {
		return nil, odd("trust/%s is not the two files of a trust set of the adopted key", jsonset.EscapeExact(name))
	}
	if len(f.signs) != len(f.plan.Signatures) || f.signsCut {
		return nil, odd("the journal of signatures does not list every signature of the plan, and a run writes its trust set after them")
	}
	certPath, ascPath := dir+"/"+fp+personalset.CertificateExt, dir+"/"+fp+personalset.ArmouredExt
	read := func(path string) ([]byte, error) {
		b, err := fsx.ReadFile(fsys, path)
		switch {
		case err == nil:
			return b, nil
		case errors.Is(err, fsx.ErrLink), errors.Is(err, fsx.ErrNotRegular), errors.Is(err, fsx.ErrTooLarge), errors.Is(err, fsx.ErrTooMany), errors.Is(err, fs.ErrNotExist):
			return nil, odd("a file of trust/%s is not a plain file of the size of a certificate", jsonset.EscapeExact(name))
		}
		return nil, fmt.Errorf("a file of the trust set %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(dir), err)
	}
	cert, err := read(certPath)
	if err != nil {
		return nil, err
	}
	asc, err := read(ascPath)
	if err != nil {
		return nil, err
	}
	// The digest is the file's own, since no record holds one: the check says that the set is one whole set of this key under its own name, which is what the
	// history will hold the record to, and nothing about the certificate being the one that the run made.
	digest := files.Digest(cert)
	if _, err := personalset.Check(fsys, dir, want, digest); err != nil {
		var pe *personalset.Error
		if errors.As(err, &pe) {
			return nil, odd("trust/%s is not a whole trust set: %s", jsonset.EscapeExact(name), strings.TrimSpace(pe.Member+" "+pe.Reason))
		}
		return nil, fmt.Errorf("the trust set %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(dir), err)
	}
	set := &closedSet{name: name, files: []files.FileRef{{Path: ascPath, SHA256: files.Digest(asc)}, {Path: certPath, SHA256: digest}}}
	slices.SortFunc(set.files, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	return set, nil
}

// renewsCompany reports whether the stopped run was the renewal of a company's root, alone or beside an intermediate.
func (f *closeFacts) renewsCompany() bool {
	return f.plan.Renewal != nil && f.plan.Renewal.CertificateSerial != ""
}

// standingCompanySet is [standingSet] for the renewal of a company's root and for the end of a root key: the one folder is listed when it holds the files
// want of the trust set that the plan writes and nothing else, and the journal shows every signature of the plan, which is written before the set.
func standingCompanySet(fsys fsx.FS, name string, f *closeFacts, want []string, certificateOnly bool) (*closedSet, error) {
	shown := jsonset.EscapeExact(name)
	odd := func(what string) error {
		return refused(ReasonSetStands, "a trust set stands that no record lists, and close does not list it: %s; ritueel check history says what stands", what)
	}
	if len(f.signs) != len(f.plan.Signatures) || f.signsCut {
		return nil, odd("the journal of signatures does not list every signature of the plan, and a run writes its trust set after them")
	}
	dir := trustDir + "/" + name
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", jsonset.EscapeExact(dir), err)
	}
	want, what := slices.Clone(want), "the four files of a trust set of a company"
	switch {
	case len(want) > len(companySetNames(certificateOnly)):
		what = "the files that the plan names"
	case certificateOnly:
		what = "the three files of a trust set of a company"
	}
	slices.Sort(want)
	var have []string
	for _, e := range ents {
		// the vouches are the only files of a set below a folder of it
		if e.IsDir() {
			sub, err := fsx.ReadDir(fsys, dir+"/"+e.Name())
			if err != nil {
				return nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", jsonset.EscapeExact(dir+"/"+e.Name()), err)
			}
			for _, s := range sub {
				have = append(have, e.Name()+"/"+s.Name())
			}
			if len(sub) > 0 {
				continue
			}
		}
		have = append(have, e.Name())
	}
	slices.Sort(have)
	if !slices.Equal(have, want) {
		return nil, odd("trust/" + shown + " is not " + what)
	}
	set := &closedSet{name: name}
	for _, file := range want {
		b, err := fsx.ReadFile(fsys, dir+"/"+file)
		if err != nil {
			return nil, fmt.Errorf("a file of the trust set %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(dir), err)
		}
		set.files = append(set.files, files.FileRef{Path: dir + "/" + file, SHA256: files.Digest(b)})
	}
	return set, nil
}

// severalKeys reports whether the trust set of the stopped run is the set of a bundle with several keys: a key on a root
// card signed, or subkeys were to be added or revoked, which only such a bundle does.
func (f *closeFacts) severalKeys() bool { return f.underRoot() || f.plan.ChangesSubkeys() != nil }

// underRoot reports whether a key on a root card signed what the stopped run of a change planned.
func (f *closeFacts) underRoot() bool {
	return f.plan.Root != nil && f.plan.Root.Store == files.StorePIV
}

// changeWords are the lines that close prints before the confirmation for the stopped run of a change of the adopted key: what the closing record lists,
// and what became of the signatures. It is nil for any other plan.
func (f *closeFacts) changeWords() []string {
	if !f.change {
		return nil
	}
	const keep = "it is not trust, no ceremony follows it, and its certificate is not to be imported into any OpenPGP program or published"
	if f.renewsCompany() || f.plan.CompanyRetire != nil {
		return f.companyRenewalCloseWords()
	}
	var lines []string
	switch {
	case f.set != nil:
		lines = append(lines, fmt.Sprintf("the stopped run left the trust set trust/%s, and the closing record lists its files, so that its number is never used again: %s", jsonset.EscapeExact(f.set.name), keep))
		for _, a := range f.set.files {
			lines = append(lines, fmt.Sprintf("  %s, digest %s", jsonset.EscapeExact(a.Path), a.SHA256))
		}
	case f.trustTemp == standsYes:
		lines = append(lines, "a temporary name stands in trust/, and every reader of the bundle skips it: what stands under it is named below, with its digests; it may be the certificate of the stopped run, with signatures that the real key made: "+keep+"; nothing is to be deleted by hand")
	case f.trustTemp == standsUnknown:
		lines = append(lines, "whether a temporary folder of the writer stands in trust/ was not established: if one does, every reader of the bundle skips it, and it may hold the certificate of the stopped run, with signatures that the real key made: "+keep)
	case f.backup != nil && f.backup.file != nil:
		lines = append(lines, "no trust set stands from the stopped run; the binding that it made, if it made one, is inside the backup, which only its passphrase opens")
	case len(f.born) > 0 && f.underRoot():
		lines = append(lines, "no trust set stands from the stopped run, so no file of the bundle holds a signature of the published key that the journal lists")
	case len(f.born) > 0:
		lines = append(lines, "no trust set stands from the stopped run, so no file of the bundle holds a signature of the adopted key that the journal lists")
	case f.plan.SubkeyChanges != nil && len(f.plan.Signatures) == 0:
		lines = append(lines, "no trust set stands from the stopped run: no day-to-day key was added, and the run signs nothing")
	default:
		lines = append(lines, "no trust set stands from the stopped run, so no file of the bundle holds the signatures that the journal lists")
	}
	if f.backup != nil {
		lines = append(lines, f.backupWords()...)
	}
	if f.plan.CloudSigningKey != nil {
		lines = append(lines, f.cloudSigningLines()...)
	} else {
		lines = append(lines, f.cardWords()...)
	}
	if f.plan.Renewal != nil {
		lines = append(lines, "the stopped run was a renewal: it made no key, and nothing on a card changed")
	}
	return append(lines, "the certificate of the newest completed ceremony stays the certificate of the key")
}

// companyRenewalCloseWords is [closeFacts.changeWords] for the renewal of a company's root and for the end of a root key.
func (f *closeFacts) companyRenewalCloseWords() []string {
	var lines []string
	switch {
	case f.set != nil:
		lines = append(lines, fmt.Sprintf("the stopped run left the trust set trust/%s, and the closing record lists its files, so that its number is never used again: "+
			"it is not trust, no ceremony follows it, and none of its files is to be published", jsonset.EscapeExact(f.set.name)))
		for _, a := range f.set.files {
			lines = append(lines, fmt.Sprintf("  %s, digest %s", jsonset.EscapeExact(a.Path), a.SHA256))
		}
	case f.trustTemp == standsYes:
		lines = append(lines, "a temporary name stands in trust/, and every reader of the bundle skips it: what stands under it is named below, with its digests; "+
			"it may hold signatures that the real key made: it is not to be published, and nothing is to be deleted by hand")
	case f.trustTemp == standsUnknown:
		lines = append(lines, "whether a temporary folder of the writer stands in trust/ was not established: if one does, every reader of the bundle skips it")
	default:
		lines = append(lines, "no trust set stands from the stopped run, so no file of the bundle holds a signature that the journal lists")
	}
	if r := f.plan.CompanyRetire; r != nil {
		return append(lines, "the stopped run was the end of the root key "+jsonset.EscapeExact(r.Label)+": it made no key, and nothing on a card changed",
			"the root key "+jsonset.EscapeExact(r.Label)+" did not end: it is as active as before",
			"the newest completed trust set stays the trust of the company")
	}
	lines = append(lines, leftAnswerWords(f.answer)...)
	what := "a renewal"
	if f.plan.Intermediate != nil {
		what = "a signature of an intermediate"
	}
	return append(lines, "the stopped run was "+what+": it made no key, and nothing on a card changed",
		"the newest completed trust set stays the trust of the company")
}

// closeBirth is one birth of the plan of the stopped run of a change: the slot, the name of its request, whether the journal of births has a line for
// the slot, and whether the folder of the request stands.
type closeBirth struct {
	slot, request string
	listed        bool
	stands        standing
}

// readCloseBirths reads the births of the plan of a change. A plan whose births are not of the form that ritueel writes gives none: close lists the
// journals as they are.
func readCloseBirths(fsys fsx.FS, f *closeFacts) []closeBirth {
	if !f.change {
		return nil
	}
	var births []struct {
		Place string `json:"place"`
	}
	var bindings struct {
		Subkeys []struct {
			Request     string `json:"request"`
			Fingerprint string `json:"fingerprint"`
		} `json:"subkeys"`
	}
	for _, x := range []struct {
		from any
		to   any
	}{{f.plan.Births, &births}, {f.plan.Bindings, &bindings}} {
		raw, err := json.Marshal(x.from)
		if err != nil || json.Unmarshal(raw, x.to) != nil {
			return nil
		}
	}
	var requests []string
	for _, s := range bindings.Subkeys {
		if s.Fingerprint == "" && fsx.CheckName(s.Request) == nil && !strings.Contains(s.Request, "/") {
			requests = append(requests, s.Request)
		}
	}
	if len(requests) != len(births) {
		return nil
	}
	var out []closeBirth
	for i, b := range births {
		_, _, slot := slotIndex(b.Place)
		c := closeBirth{slot: slot, request: requests[i], stands: standsYes}
		for _, l := range f.births {
			line, err := files.ReadBirthLine(l)
			c.listed = c.listed || (err == nil && line.Place == b.Place)
		}
		if _, err := fsx.ReadDir(fsys, "requests/"+c.request); errors.Is(err, fs.ErrNotExist) {
			c.stands = standsNot
		} else if err != nil {
			c.stands = standsUnknown
		}
		out = append(out, c)
	}
	return out
}

// closeLooksAt are the folders that close looks at for temporary names beside its own: requests/, where the run of a plan with births writes.
func closeLooksAt(born []closeBirth) []string {
	if len(born) == 0 {
		return nil
	}
	return []string{"requests"}
}

// cardWords are the lines of close for the keys that the card made or may have made in the stopped run.
func (f *closeFacts) cardWords() []string {
	var lines []string
	for _, b := range f.born {
		request := "requests/" + jsonset.EscapeExact(b.request) + "/"
		var line string
		switch {
		case b.stands == standsYes:
			line = request + " stands: the next apply binds its key and makes no new key"
		case b.stands == standsUnknown:
			line = "whether " + request + " stands was not established: look before the next apply"
		case b.listed:
			line = "no " + request + " stands, and the journal of births lists the key: the " + b.slot + " slot of the card holds it if nothing else was put there; " +
				"the next plan names it, and a run destroys it and refuses any other key in the slot"
		default:
			line = "no " + request + " stands, and the journal of births lists no key for the " + b.slot + " slot of the card: a key may be in it, and the next plan says so"
		}
		lines = append(lines, line)
	}
	return lines
}

// wayOn says how to go on after the close of this ceremony; see [wayOn]. After the close of a change the way on is to apply again with the key directory
// that the key is in, since a change writes nothing there.
func (f *closeFacts) wayOn(way *closeWay) []string {
	if f.plan.CloudBirth != nil {
		return f.cloudWayOn()
	}
	if f.company != nil {
		return f.companyWayOn()
	}
	if f.left != nil {
		return birthWayOn(slices.ContainsFunc(f.left.files, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, "roots/") }), len(f.plan.MainKeyBirth.Keys))
	}
	if f.sealed != nil {
		if f.plan.CardAdoption != nil {
			return f.rootCardWayOn(way)
		}
		return f.setupWayOn(way)
	}
	if f.loads() {
		return loadWayOn(way)
	}
	if f.answers() {
		return f.cardAnswerWayOn(way)
	}
	if !f.change {
		return wayOn(f.adoption, way)
	}
	lines := append([]string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}, f.backupWayOn()...)
	lines = append(lines, f.cloudSigningWayOn()...)
	const hands = "nothing is to be deleted or changed in the history by hand"
	for _, a := range f.answer {
		lines = append(lines, "take "+jsonset.EscapeExact(a.Path)+" out of the bundle before the next apply: it is no answer")
	}
	if f.plan.SubkeyChanges != nil { // apply does not make this plan: the person names the keys
		return append(lines, "to try again, run ritueel revoke again in this bundle with the same words as before: it makes a new plan; "+hands)
	}
	if f.renewsCompany() || f.plan.CompanyRetire != nil { // what [inTheWay] knows is of a person's bundle
		return append(lines, "to try again, run ritueel apply again in this bundle: it makes a new plan; "+hands)
	}
	with := " with the same key directory"
	if f.underRoot() {
		with = ""
	}
	apply := "ritueel apply"
	if standbyOnly(f.plan.Renewal, f.plan.Root) {
		apply += " --with " + jsonset.EscapeExact(cardFileName(f.plan.Wanted))
	}
	switch {
	case way != nil && way.known && len(way.words) == 0:
		return append(lines, "to try again, run "+apply+" again in this bundle"+with+": it makes a new plan; "+hands)
	case way != nil && way.known:
		return append(lines, "ritueel apply cannot be run again in this bundle yet: "+strings.Join(way.words, "; ")+"; "+hands)
	}
	return append(lines, "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says; "+hands)
}
