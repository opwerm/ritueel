package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/cards"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// defaultKeys is the number of keys that the first apply makes for a root: two (record 0005, rule 20,
// "two keys of each root by default"). The labels are the next free letters, A then B (record 0006,
// rule 2).
const defaultKeys = 2

// changeCreate is the one change of the first apply: a key is made (record 0007, rule 1).
const changeCreate = "create"

// Reason codes of a refusal that Find makes.
const (
	// ReasonUnfinishedCeremony is the reason code of an apply that is refused because an attempt is
	// open: a ceremony folder holds attempt.json and no ceremony record.
	ReasonUnfinishedCeremony = "unfinished-ceremony"
)

// leftOutReason is the reason that a request gives in leaves_out: the first apply answers no
// request (record 0007, rule 9: a change of the root keys runs alone).
const leftOutReason = "a change of the root keys runs alone (record 0007, rule 9)"

// maxRequestNames is the most names under requests/ that Find keeps.
const maxRequestNames = wanted.MaxFiles

// maxRootsRead is the most root files whose bytes Find reads. This version builds one root, so a
// bundle of two or more root files is refused whatever they hold; the first few are read only so
// that the refusal can name what is wrong with them (a kind that is not built, a root that is not a
// test root). A bundle of more root files is refused from their names, and none is read.
const maxRootsRead = 8

// rootFiles are the root files of a bundle as Find reads them: all the names, in order, and the
// roots of those names when there are no more than maxRootsRead of them.
type rootFiles struct {
	// names are the names of every root file, without ".yaml", in the order of the names.
	names []string
	// roots are the roots of the names, in the same order; nil when the names are more than
	// maxRootsRead and none was read.
	roots []*wanted.Root
}

// unread reports whether the files were too many to be read.
func (r rootFiles) unread() bool { return len(r.names) > len(r.roots) }

// FindInput is what Find reads: the bundle, from its root folder. Find reads and writes nothing
// else.
type FindInput struct {
	// FS is the root folder of the bundle. Find only reads it.
	FS fsx.FS
	// Now is the clock of the command's environment. Find reads it once, and only for a personal bundle,
	// whose keys are judged against the day they expire. A nil clock is an error for a personal bundle and
	// is not read for another.
	Now func() time.Time
	// With names the card file of the root card that signs a renewal of a company's root in place of the card of the
	// year, and Reason why (record 0007, rule 16). In a person's bundle With names the card file of the standby's root
	// card, and Find then finds its one visit (record 0008, rule 39), with no Reason. Both are empty in every other case.
	With, Reason string
	// WithoutRequest names the delegations of intermediates that are due, have no new request, and that a renewal of a
	// company's root goes on without (record 0007, rule 19). It is empty in every other case.
	WithoutRequest []string
}

// Change is one change that a plan applies: the word and the object it applies to, for example
// {"create", "x509/A"} (docs/reference/ceremony-record.md, "The plan": the names of the members are
// Proposed). The object is the name of the wanted root file, a slash and the label of the key.
type Change struct {
	Change string `json:"change"`
	Object string `json:"object"`
}

// LeftOut is one change that a plan leaves out, with the reason: for a request,
// {"requests/acme-ca-2027", "..."}.
type LeftOut struct {
	Object string `json:"object"`
	Reason string `json:"reason"`
}

// Found is what Find returns: what a plan would apply and what it would leave out, and what the plan
// is made from.
type Found struct {
	// Applies are the changes, in the order the plan lists them. Empty when there is nothing to
	// apply.
	Applies []Change
	// LeavesOut are the changes that are left out, with the reason, in the order of the names.
	LeavesOut []LeftOut
	// Notes are lines for a person beside a plan: the cards of a company bundle whose set-up is not built, beside a plan of nothing, and the
	// root cards that wait for their adoption while other work is due.
	Notes []string
	// NoKey are lines for a person, one for each delegation for which a card would make a key if its file said so, and which is left out.
	NoKey []string
	// Root is the one wanted root file of this version; nil when there is nothing to apply.
	Root *wanted.Root
	// Settings is ritueel.yaml.
	Settings *wanted.Settings
	// Wanted are the wanted files that the plan uses, in path order: ritueel.yaml and the root
	// file. They are the bytes that were read, and the plan lists their digests.
	Wanted []wanted.File
	// State is the state of the bundle that Find judged: no ceremony record and no trust set, or for a personal bundle its history as it is.
	State *history.State
	// Key and Facts are the verified state of the adopted key and what the history says of the ceremonies, for a personal bundle that holds its
	// adoption, or the birth of its first two main keys; nil for any other. Before that birth Facts stands alone.
	Key   *personalstate.State
	Facts *personalstate.Facts
	// binds are the subkeys to bind, one for each entry of Applies, in the same order.
	binds []bindWanted
	// setup is the set-up of a card, when that is the one change; binds is then empty.
	setup *files.CardSetup
	// encryption is the make of an encryption key, when that is the one change; binds is then empty.
	encryption *dueEncryption
	// load is the load of an encryption key on a card, when that is the one change; binds is then empty.
	load *dueLoad
	// rootCard is the adoption of a root card, when that is the one change; binds is then empty.
	rootCard *files.CardAdoptionPlan
	// cardAnswer is the answer to a request for card secrets, when that is the one change; binds is then empty.
	cardAnswer *files.CardSecretsAnswerPlan
	// mainKeys is the birth of the new main keys, when that is what is to be done; binds is then empty.
	mainKeys *dueMainKeys
	// company is the birth of a company's root on root cards, or the requests for card secrets that it waits for.
	company *dueCompany
	// keyDiffers and wantedEnd are what the wanted files ask of the adopted key itself: another state than it has, its end apart, and its valid_until.
	keyDiffers bool
	wantedEnd  time.Time
	// publishedCard is the name of the card file of the published key, when that is the active one.
	publishedCard string
	// pairUntil is the end of the overlap of a wanted new pair that waits, since something under the published key ends before it: a renewal goes up to it.
	pairUntil time.Time
	// standbyCard and standbyEnd are the card file of the live standby's root card and the end of that key; "" without them.
	standbyCard string
	standbyEnd  time.Time
	// now is the clock that a personal Find was given.
	now func() time.Time
	// notBuilt is set when the wanted files ask for nothing but a change of the adopted key itself: the error of [Find]
	// when no renewal is due.
	notBuilt error
	// renewal is what a renewal under the active main key would sign again, nil without one. It is apart from Applies:
	// its changes are those of its plan. renewalNow is set when this apply is that renewal, and every other change then
	// waits for the next one. renewalWanted are the wanted files of the plan that was made of it.
	renewal       *dueRenewal
	renewalNow    bool
	renewalWanted []wanted.File
}

// Nothing reports whether Find found nothing to apply. A Found of this kind has no plan.
func (f *Found) Nothing() bool { return f == nil || len(f.Applies) == 0 && !f.renewalNow }

// Find is the function of record 0005, rules 4 and 5: it reads the wanted files and the state of
// the bundle and says what is not applied yet. Nothing is stored (rule 4) and nothing is written. In
// this version it knows three cases: the first apply of a bundle that has one wanted test root of the
// kind x509 and no history (the change create), the first apply of a personal bundle, whose wanted
// key is adopted (the change adopt: see findAdoption), and a later apply of a personal bundle, which binds
// subkeys under the adopted key (the change bind-subkey: see findChange). It returns
// an error, and no Found, for a bundle that is in another state and for a wanted file that it cannot use. The order of the refusals is: a wanted file that fails its
// check (exit code 1); a history that fails its own check (exit code 3); a history whose order cannot
// be settled (exit code 1); an open attempt (exit code 3, [ReasonUnfinishedCeremony]); a bundle that
// is not in the first state (exit code 1, [ErrNotFirst]); a root that is not built (exit code 1,
// [ErrNotBuilt]); a request name that is not a plain name (exit code 1). The names of the root files
// are listed and counted before any is read, and when there are more than maxRootsRead of them none
// is read: that bundle is refused as not built, at the place of that refusal, whatever the files hold. A
// personal bundle is judged with the clock of [FindInput.Now]: when its wanted files fail their check it is
// the first refusal, and when they pass it has one change, the adoption of its key. The day on which the key expires is
// judged after the history, and only while the key is not adopted: a later ceremony extends an adopted key that has ended.
func Find(ctx context.Context, in FindInput) (*Found, error) {
	if ctx == nil {
		return nil, errors.New("ceremony: there is no context")
	}
	if in.FS == nil {
		return nil, errors.New("ceremony: there is no bundle to read")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	settings, rf, pf, err := readWanted(ctx, in.FS, in.Now)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	software := wanted.SoftwareRoot(settings, rf.roots) != nil
	switch {
	case in.Reason != "" && settings.Personal:
		return nil, &UsageError{Msg: standbyReasonWords}
	case in.Reason != "" && software:
		return nil, &UsageError{Msg: softwareReasonWords}
	case software && len(in.WithoutRequest) == 0:
	case (in.With != "" || in.Reason != "") && !settings.Personal && len(settings.RootKeys()) == 0:
		return nil, &UsageError{Msg: noCompanyRenewalWith}
	case len(in.WithoutRequest) != 0 && (settings.Personal || len(settings.RootKeys()) == 0):
		return nil, &UsageError{Msg: noCompanyRenewalWithout}
	}
	insp, err := inspect(ctx, in.FS)
	if err != nil {
		return nil, err
	}
	st := insp.State
	if settings.Personal {
		// a personal bundle is judged by the phase of its history: an open attempt, then what the ceremonies of the bundle were
		if err := refuseWhileOpenPersonal(in.FS, st); err != nil {
			return nil, err
		}
		facts, err := personalstate.ReadFacts(in.FS, st)
		if err != nil {
			return nil, factsError(err)
		}
		phase, key, err := bundleState(in.FS, insp, facts)
		if err != nil {
			return nil, err
		}
		if phase.Adopted() {
			if err := refuseNoEarlierKey(rf); err != nil {
				return nil, err
			}
		}
		if phase.HoldsKey() {
			requests, err := requestNames(in.FS)
			if err != nil {
				return nil, err
			}
			found, err := findChange(in.FS, settings, rf, pf, facts, st.Chain, key, requests, in.Now)
			if err != nil {
				return nil, err
			}
			if found.notBuilt != nil {
				if in.With == "" {
					if err := planRenewal(found, in.FS, st.Chain, pf); err != nil {
						return nil, err
					}
				}
				if !found.Renews() {
					return nil, found.notBuilt
				}
				found.State = st
				return found, nil
			}
			if in.With != "" { // the visit of the standby's card: that renewal and nothing else (record 0008, rule 39)
				if err := planStandbyVisit(found, in.FS, st.Chain, pf, in.With); err != nil {
					return nil, err
				}
				found.State = st
				return found, nil
			}
			if err := planRootCard(found, pf.cards, facts.RootCards); err != nil {
				return nil, err
			}
			if err := planMainKeys(found, in.FS, pf.cards, pf.userIDs, facts.RootCards); err != nil {
				return nil, err
			}
			if err := planAskedRootCard(found, in.FS, pf.cards, facts.RootCards); err != nil {
				return nil, err
			}
			if err := planCardAnswer(found, in.FS, pf.cards, facts); err != nil {
				return nil, err
			}
			// last: it changes none of what is above
			if err := planRenewal(found, in.FS, st.Chain, pf); err != nil {
				return nil, err
			}
			found.State = st
			return found, nil
		}
		if in.With != "" {
			return nil, &UsageError{Msg: standbyWithWords + "; this bundle has no standby key yet"}
		}
		if pf.dayErr != nil {
			return nil, pf.dayErr
		}
		if slices.ContainsFunc(rf.roots, noEarlierKey) {
			return findFirstBirth(in, settings, rf, pf, st, facts)
		}
		if err := refuseStoppedBirth(in.FS, facts); err != nil {
			return nil, err
		}
	} else {
		if software {
			return findSoftware(in, settings, rf, pf, insp)
		}
		if len(settings.RootKeys()) > 0 {
			if err := refuseWhileOpenBundle(in.FS, st); err != nil {
				return nil, err
			}
			return findCompanyBirth(in, settings, rf, pf.cards, st)
		}
		if err := refuseWhileOpenBundle(in.FS, st); err != nil {
			return nil, err
		}
		if err := refuseCompanyNotFirst(in.FS, st); err != nil {
			return nil, err
		}
	}
	if err := notBuilt(settings, rf); err != nil {
		return nil, err
	}
	requests, err := requestNames(in.FS)
	if err != nil {
		return nil, err
	}
	if settings.Personal {
		return findAdoption(settings, rf, pf, st, requests)
	}
	found := &Found{Settings: settings, State: st}
	for _, name := range requests {
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: "requests/" + name, Reason: leftOutReason})
	}
	if len(rf.roots) == 0 {
		// a card with nothing else to apply is said; it blocks no other ceremony
		if planCardSetups {
			found.Notes = companySetUpNotes(pf.cards)
		}
		return found, nil
	}
	root := rf.roots[0]
	for i := range defaultKeys {
		found.Applies = append(found.Applies, Change{Change: changeCreate, Object: root.Name + "/" + labelOf(i)})
	}
	found.Root = root
	found.Wanted = []wanted.File{settings.File, root.File}
	return found, nil
}

// labelOf is the label of the i-th key of a root: the next free letters from A (record 0006, rule 2).
func labelOf(i int) string { return string(rune('A' + i)) }

// readWanted reads ritueel.yaml, the root files and every delegation file, and refuses the first one
// that fails its own check, with an error that names the path (escaped by the error itself). The
// names of the root files are listed and counted before any is read; the bytes of the root files are
// read only when there are no more than maxRootsRead of them. The delegation files are read and
// checked one at a time, and not used or kept. The card files are checked last, as a whole, and not kept
// either. A canceled context is returned as it is: it is not a refused file.
//
// For a personal bundle the delegations and the cards are kept and returned. The last step reads
// want/openpgp.yaml when it exists and judges every file against the others ([wanted.CheckPersonal]) with the
// time of now; a bundle that is not personal is judged by [wanted.CheckCompanyRoots] instead.
func readWanted(ctx context.Context, fsys fsx.FS, now func() time.Time) (*wanted.Settings, rootFiles, personalFiles, error) {
	return readWantedClock(ctx, fsys, func(rootFiles) func() time.Time { return now })
}

// readWantedClock is [readWanted] that takes the clock of the check across the files from the root files that were read: a caller that judges the day of a
// key against another time than the clock of its own (status, for a key that has ended) says which.
func readWantedClock(ctx context.Context, fsys fsx.FS, clock func(rootFiles) func() time.Time) (*wanted.Settings, rootFiles, personalFiles, error) {
	refused := func(err error) error {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
	}
	none := personalFiles{}
	settings, err := wanted.LoadSettings(fsys)
	if err != nil {
		return nil, rootFiles{}, none, refused(err)
	}
	names, err := wanted.ListRootNames(fsys)
	if err != nil {
		return nil, rootFiles{}, none, refused(err)
	}
	rf := rootFiles{names: names}
	if len(names) <= maxRootsRead {
		if rf.roots, err = wanted.LoadRoots(fsys, names); err != nil {
			return nil, rootFiles{}, none, refused(err)
		}
	}
	var delegations []*wanted.Delegation
	if settings.Personal || wanted.SoftwareRoot(settings, rf.roots) != nil {
		delegations, err = wanted.ListDelegations(fsys, settings)
	} else {
		err = wanted.CheckDelegations(fsys, settings)
	}
	if err != nil {
		return nil, rootFiles{}, none, refused(err)
	}
	cardFiles, err := cards.Load(ctx, fsys)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, rootFiles{}, none, err
		}
		return nil, rootFiles{}, none, refused(err)
	}
	userIDs, dayErr, err := checkAcross(fsys, settings, rf, delegations, cardFiles, clock(rf))
	if err != nil {
		return nil, rootFiles{}, none, refused(err)
	}
	if dayErr != nil {
		dayErr = refused(dayErr)
	}
	pf := personalFiles{delegations: delegations, userIDs: userIDs, dayErr: dayErr}
	if settings.Personal || planCardSetups || len(settings.RootKeys()) > 0 || wanted.SoftwareRoot(settings, rf.roots) != nil {
		pf.cards = cardFiles
	}
	return settings, rf, pf, nil
}

// checkAcross judges the wanted files against each other once each has passed its own reader: for a personal
// bundle the check of [wanted.CheckPersonal], with want/openpgp.yaml when it exists and the time of now, and for
// a bundle that is not personal the refusal of the members that only a person's OpenPGP root has.
//
// A fault that is the day of the key alone is dayErr and no error: whether it counts depends on the history, which is read later.
func checkAcross(fsys fsx.FS, s *wanted.Settings, rf rootFiles, delegations []*wanted.Delegation, cardFiles []*wanted.Card, now func() time.Time) (ids *wanted.UserIDs, dayErr, err error) {
	if !s.Personal {
		if root := wanted.SoftwareRoot(s, rf.roots); root != nil {
			if err := wanted.CheckSoftware(s, rf.roots, cardFiles); err != nil {
				return nil, nil, err
			}
			return nil, nil, wanted.CheckSoftwareSubkeys(root, delegations, cardFiles)
		}
		return nil, nil, wanted.CheckCompanyRoots(rf.roots)
	}
	if rf.unread() {
		return nil, nil, &wanted.Error{Path: wanted.RootsDir, Msg: "a personal bundle has one root file, and this folder holds more than one"}
	}
	userIDs, err := wanted.LoadUserIDs(fsys)
	if errors.Is(err, fs.ErrNotExist) {
		userIDs, err = nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	at, err := Env{Now: now}.now()
	if err == nil && at.IsZero() {
		err = errNoClock // a clock that gives the zero time is no clock
	}
	if err != nil {
		return nil, nil, err
	}
	err = wanted.CheckPersonal(s, rf.roots, delegations, cardFiles, userIDs, at)
	if err != nil && wanted.CheckPersonalFiles(s, rf.roots, delegations, cardFiles, userIDs) == nil {
		return userIDs, err, nil
	}
	return userIDs, nil, err
}

// inspect reads the history of the bundle once and returns its inspection, whose state is set, or the reason there is none: a
// finding that fails is a refusal (exit code 3) with the codes of the findings, and a clean history
// whose order of root lists cannot be settled is a failure (exit code 1), because a check that cannot
// run is not a pass.
func inspect(ctx context.Context, fsys fsx.FS) (*history.Inspection, error) {
	insp, err := history.Inspect(ctx, fsys)
	return judgeInspection(insp, err)
}

// judgeInspection turns what [history.Inspect] returned into an inspection that is clean and has a state, or an error.
func judgeInspection(insp *history.Inspection, err error) (*history.Inspection, error) {
	if err != nil {
		return nil, fmt.Errorf("the history of the bundle could not be read, and nothing was written: %w", err)
	}
	if insp == nil || insp.Report == nil {
		return nil, errors.New("the history check gave no report, and nothing was written")
	}
	if !insp.Report.Clean() {
		reasons := make([]string, 0, len(insp.Report.Reasons()))
		for _, c := range insp.Report.Reasons() {
			reasons = append(reasons, string(c))
		}
		if len(reasons) == 0 {
			return nil, errors.New("the history check says the history fails and names no reason, and nothing was written")
		}
		return nil, &RefusedError{
			Reasons: reasons,
			Msg:     fmt.Sprintf("the history of the bundle fails its own check (findings: %d): run ritueel check history; nothing was written", len(insp.Report.Failing())),
		}
	}
	if insp.State == nil {
		if insp.OrderErr != nil {
			return nil, fmt.Errorf("the history of the bundle cannot be used, and nothing was written: %w", insp.OrderErr)
		}
		return nil, errors.New("the history check gave no state, and nothing was written")
	}
	return insp, nil
}

// refuseWhileOpen is the one place of the rule that an apply makes no plan and runs no plan while an
// attempt is open (issue 140, the stricter of the two readings): a ceremony folder that holds an
// attempt and no ceremony record is refused with the reason [ReasonUnfinishedCeremony] (exit code 3),
// and the text names the folder, escaped. A bundle with an open attempt cannot be applied to again until
// the attempt is closed with ritueel close.
func refuseWhileOpen(st *history.State) error {
	if st == nil || len(st.Unfinished) == 0 {
		return nil
	}
	return &RefusedError{
		Reasons: []string{ReasonUnfinishedCeremony},
		Msg:     "an attempt is open in " + openFoldersText(st) + ": the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder, unless a root file or a trust set stands from the stopped run: closing that case is not built yet, and ritueel close refuses it; nothing was written",
	}
}

// refuseWhileOpenBundle is [refuseWhileOpen] for a bundle that is not personal, which holds its words to the kind of each open attempt, read
// from its plan. The birth of a company's root and the adding of a root key are closed whatever their run left ([refuseWhileOpenCompany]). The first apply that leaves a root
// file or a trust set is not ([setStands]), so it keeps the exception. Where a plan cannot be read, the kinds differ or are another one, or there
// are more than [maxOpenLooked] attempts, the words promise neither.
func refuseWhileOpenBundle(fsys fsx.FS, st *history.State) error {
	if st == nil || len(st.Unfinished) == 0 {
		return nil
	}
	company, first := 0, 0
	for _, name := range st.Unfinished[:min(len(st.Unfinished), maxOpenLooked)] {
		f, err := readCloseFacts(fsys, name)
		switch {
		case err != nil:
		case f.plan.CompanyBirth != nil || f.plan.CloudBirth != nil || f.plan.CompanyAdd != nil || f.plan.CompanyRetire != nil:
			company++
		case f.plan.MainKeyBirth == nil && !f.change && f.plan.TrustSequence != nil:
			first++
		}
	}
	switch len(st.Unfinished) {
	case company:
		return refuseWhileOpenCompany(st)
	case first:
		return refuseWhileOpen(st)
	}
	return &RefusedError{
		Reasons: []string{ReasonUnfinishedCeremony},
		Msg: "an attempt is open in " + openFoldersText(st) + ": the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed " +
			"with ritueel close, the name of that folder and --reason; where ritueel close cannot settle it, it says why and writes no record; nothing was written",
	}
}

// openFoldersText names the open ceremony folders of the state, three at most, escaped, and how many more there are.
func openFoldersText(st *history.State) string {
	const shown = 3
	var names []string
	for i, n := range st.Unfinished {
		if i == shown {
			break
		}
		names = append(names, "history/"+jsonset.EscapeExact(n))
	}
	text := strings.Join(names, ", ")
	if more := len(st.Unfinished) - shown; more > 0 {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

// refuseCompanyNotFirst refuses a bundle that is not a personal bundle and is not in the first state: it has
// a ceremony record, a trust set or an entry under roots/. This version makes the first apply of a company
// bundle only. (A folder of history/ that holds an attempt is [refuseWhileOpen]'s, and a personal bundle is
// judged by [judgeBundle].)
func refuseCompanyNotFirst(fsys fsx.FS, st *history.State) error {
	if st == nil {
		return errors.New("the history gave no state, and nothing was written")
	}
	notFirst := func(what string) error {
		return fmt.Errorf("%w: the bundle has %s; the later applies are not built yet, and nothing was written", ErrNotFirst, what)
	}
	if st.Records > 0 {
		return notFirst("a ceremony record")
	}
	if len(st.Lists) > 0 || st.Newest != nil {
		return notFirst("a trust set")
	}
	ents, err := fsx.ReadDir(fsys, "roots")
	switch {
	case err == nil:
		if len(ents) > 0 {
			return notFirst("an entry under roots/")
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return fmt.Errorf("the folder roots/ cannot be listed, and nothing was written: %w", err)
	}
	return nil
}

// notBuilt refuses what the first apply of this version does not make, with a text that names the
// file and what to do (exit code 1, [ErrNotBuilt]). A personal bundle is not refused here: its key is
// adopted (findAdoption). The order is: a root of the kind openpgp or ssh; a root that is not a test root; two roots of one kind. A
// root of a kind that is not built is never left out silently: a label that was made without an OpenPGP
// primary could never get one, because a label names a key and is not reused. A bundle of more root
// files than Find reads (maxRootsRead) is refused first, from the names alone, because none of those
// files was read.
func notBuilt(s *wanted.Settings, rf rootFiles) error {
	if s.Personal {
		// A personal bundle is adopted (findAdoption), and what it holds beyond that is left out of the plan.
		return nil
	}
	if rf.unread() {
		path := func(name string) string { return jsonset.EscapeExact(wanted.RootsDir + "/" + name + ".yaml") }
		return fmt.Errorf("%w: the bundle has %d root files, more than this version reads, and a bundle has one root of each kind; keep one of %s and %s; nothing was written", ErrNotBuilt, len(rf.names), path(rf.names[0]), path(rf.names[1]))
	}
	roots := rf.roots
	for _, r := range roots {
		switch r.Kind {
		case wanted.RootX509:
		case wanted.RootOpenPGP:
			return fmt.Errorf("%w: the root file %s is of the kind openpgp, and the OpenPGP root is not built; delete that file to apply the X.509 root, or wait for the version that builds the OpenPGP root; nothing was written", ErrNotBuilt, jsonset.EscapeExact(r.File.Path))
		default:
			return fmt.Errorf("%w: the root file %s is of the kind %s, which is not built; delete that file to apply the other roots; nothing was written", ErrNotBuilt, jsonset.EscapeExact(r.File.Path), jsonset.EscapeExact(string(r.Kind)))
		}
	}
	for _, r := range roots {
		if !r.Test {
			return fmt.Errorf("%w: the root file %s is not a test root (it has no \"test: true\"); a root that is not a test root keeps its keys under a passphrase, a card or in the cloud, which is not built; nothing was written", ErrNotBuilt, jsonset.EscapeExact(r.File.Path))
		}
	}
	if len(roots) > 1 {
		return fmt.Errorf("%w: the bundle has %d root files of the kind x509, and a bundle has one root of each kind; keep one of %s and %s; nothing was written", ErrNotBuilt, len(roots), jsonset.EscapeExact(roots[0].File.Path), jsonset.EscapeExact(roots[1].File.Path))
	}
	return nil
}

// requestNames lists the names of the delegation requests under requests/: see listRequests.
func requestNames(fsys fsx.FS) ([]string, error) {
	folders, err := listRequests(fsys)
	return folders.delegations, err
}

// requestFolders are the names under requests/ by what they are, each list in the order of the names.
type requestFolders struct {
	// delegations are the names that are not of a request for card secrets.
	delegations []string
	// cardSecrets are the folders that hold the file of a request for card secrets.
	cardSecrets []string
}

// listRequests lists the names under requests/, once. A folder that does not exist has none. A name
// that is not a plain name (fsx.CheckName) is an error that names it, escaped, and more than
// maxRequestNames names is an error: a check that cannot run is not a pass. No file is read.
func listRequests(fsys fsx.FS) (requestFolders, error) {
	var none requestFolders
	ents, err := fsx.ReadDir(fsys, "requests")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return none, nil
		}
		return none, fmt.Errorf("the folder requests/ cannot be listed, and nothing was written: %w", err)
	}
	if len(ents) > maxRequestNames {
		return none, fmt.Errorf("the folder requests/ holds more than %d names, and nothing was written", maxRequestNames)
	}
	out := requestFolders{delegations: make([]string, 0, len(ents))}
	for _, e := range ents {
		// what a write that was cut left under a temporary name is no part of the bundle (record 0006, rule 45)
		if fsx.HasTempPrefix(e.Name()) {
			continue
		}
		if err := fsx.CheckName(e.Name()); err != nil {
			return none, fmt.Errorf("the name %s under requests/ is not a plain name, and nothing was written: %w", jsonset.EscapeExact(e.Name()), err)
		}
		share := false
		if e.IsDir() {
			if share, err = holdsCardSecretsRequest(fsys, e.Name()); err != nil {
				return none, err
			}
		}
		if share {
			out.cardSecrets = append(out.cardSecrets, e.Name())
		} else {
			out.delegations = append(out.delegations, e.Name())
		}
	}
	slices.Sort(out.delegations)
	slices.Sort(out.cardSecrets)
	return out, nil
}

// holdsCardSecretsRequest reports whether the folder requests/<name> holds <name>.card-secrets.json.
// Such a folder is refused when it also holds a file of a delegation request, or when a delegation
// has its name.
func holdsCardSecretsRequest(fsys fsx.FS, name string) (bool, error) {
	request, _, err := files.CardSecretsRequestPaths(name)
	if err != nil {
		return false, nil // no request for card secrets has such a name
	}
	shown := jsonset.EscapeExact(name)
	held, err := fsx.ReadDir(fsys, "requests/"+name)
	if err != nil {
		return false, fmt.Errorf("the folder requests/%s cannot be listed, and nothing was written: %w", shown, err)
	}
	has := func(ents []fs.DirEntry, file string) bool {
		return slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return e.Name() == file })
	}
	if !has(held, path.Base(request)) {
		return false, nil
	}
	for _, suffix := range []string{handoff.FileProof, handoff.FileCSR, handoff.FileSubkey, handoff.FileSSHKey, handoff.FileSSHSig} {
		if has(held, name+"."+suffix) {
			return false, refused(ReasonRequestRefused, "the folder requests/%s holds a request for card secrets and the file %s.%s of a delegation request: a folder holds one of the two", shown, shown, suffix)
		}
	}
	delegations, err := fsx.ReadDir(fsys, wanted.DelegationsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("the folder %s/ cannot be listed, and nothing was written: %w", wanted.DelegationsDir, err)
	}
	if has(delegations, name+".yaml") {
		return false, refused(ReasonRequestRefused, "the folder requests/%s holds a request for card secrets, and a delegation has the same name: give the delegation another name", shown)
	}
	return true, nil
}
