// Package status judges what a personal bundle says is due, for the command status: from the verified state of the adopted key, the open
// attempts, the state of the history, the reports of the restore check and the clock that the caller gives. It prints nothing and reads no
// clock of its own: [Judge] takes the state and the time, so that every edge of a date can be tried with a fake clock, and [Run] reads
// the bundle and calls it.
//
// What it judges (docs/reference/cli.md, "status"; records 0005 rules 4, 5 and 10, 0007 rules 18 and 26, 0008 rules 5 and 7):
//
//   - a history that does not hold is critical, and then nothing of the key is shown as a fact, because the state cannot be verified;
//   - each open attempt is critical;
//   - the end of the adopted key: notice at 6 calendar months, alert at 3, critical at 30 days or when it is past; a certificate that
//     states no end, or that is revoked, is critical;
//   - the restore check, counted from the reports of the bundle by the rule of [Judge]; a report is a file that anyone can write and
//     proves nothing about a copy of the key by itself;
//
// A company's bundle whose root is on two root cards is judged by [Run] (company.go). A bundle of neither kind that
// holds a root list is not judged: [ErrNotPersonal].
package status

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/drills"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// Level is the level of a finding, in the words of the page.
type Level string

// The levels, lowest first.
const (
	Notice   Level = "notice"
	Alert    Level = "alert"
	Critical Level = "critical"
)

func (l Level) rank() int {
	switch l {
	case Notice:
		return 1
	case Alert:
		return 2
	case Critical:
		return 3
	}
	return 0
}

// The kinds of a finding that this package gives, and the fixed names of the findings, which are the codes a script reads.
const (
	KindHistory = "history"
	KindAttempt = "attempt"
	KindRoot    = "root"
	KindDrill   = "drill"

	// NameOrder is the history whose order of records and trust sets cannot be settled; a history that fails has the code of each failing
	// finding of check history as its name.
	NameOrder = "order-unsettled"
	// NameKeyUnverified is a history that is clean when the files of the adopted key could not be read, or do not agree with the record that lists them.
	NameKeyUnverified = "key-state-not-verified"
	// NameKeyNotJudged is a bundle that holds a completed ceremony whose key this status does not judge: a test root, or a kind that is
	// not built. Its level is alert: such a bundle shows no end of the key, no revocation and no user ID, so the key may be ending unseen. NameClockBefore is a clock that stands before the adoption of the key. NameDrillsUnreadable is a folder drills that
	// cannot be read.
	NameKeyNotJudged = "key-not-judged"
	// NameHistoryTooLong is a history that holds more completed ceremonies than this version reads: nothing is damaged, and nothing of the key is shown.
	NameHistoryTooLong = "history-too-long"
	// NameFilesStand is a bundle with no completed apply in which a root file or a trust set stands that no ceremony record lists.
	NameFilesStand       = "files-stand"
	NameClockBefore      = "clock-before-adoption"
	NameDrillsUnreadable = "drills-unreadable"
	NameKeyEnded         = "key-ended"
	NameKeyEnds          = "key-ends"
	NameKeyNoEnd         = "key-has-no-end"
	NameKeyRevoked       = "key-revoked"

	// The names above are of the active key. Those of the other main keys of a bundle with several say the role.
	NameAdoptedKeyEnded   = "adopted-key-ended"
	NameAdoptedKeyEnds    = "adopted-key-ends"
	NameAdoptedKeyNoEnd   = "adopted-key-has-no-end"
	NameAdoptedKeyRevoked = "adopted-key-revoked"
	NameStandbyKeyEnded   = "standby-key-ended"
	NameStandbyKeyEnds    = "standby-key-ends"
	NameStandbyKeyNoEnd   = "standby-key-has-no-end"
	NameStandbyKeyRevoked = "standby-key-revoked"
	// A replaced key is a published key whose place a new pair of main keys took, and that is not ended yet (record 0035).
	NameReplacedKeyEnded = "replaced-key-ended"
	NameReplacedKeyEnds  = "replaced-key-ends"
	NameReplacedKeyNoEnd = "replaced-key-has-no-end"
	// A former key is one that was published and that a standby took over. NameStandbyDue says that no standby stands
	// behind the published key.
	NameFormerKeyRevoked = "former-key-revoked"
	NameStandbyDue       = "standby-due"

	NameDrillOld     = "restore-check-old"
	NameDrillMissing = "restore-check-missing"
	NameDrillFailed  = "last-restore-check-not-passed"
)

// The codes of the information lines. Information never changes the exit code. Each is a fixed code; the ones that have a count carry it
// in [Info.Count], and the code alone is what a script reads.
const (
	// InfoNoAdoption: the personal bundle has no completed adoption yet.
	InfoNoAdoption = "no-adoption"
	// InfoNoRestoreCheck: no report of the restore check counts yet, and the first is not due.
	InfoNoRestoreCheck = "restore-check-not-yet"
	// InfoDrillsNotReports: files in drills/ that are not valid reports, counted and never named.
	InfoDrillsNotReports = "drills-not-reports"
	// InfoDrillsNotRead: valid names of reports beyond the limit of the listing, which were not read.
	InfoDrillsNotRead = "drills-not-read"
	// InfoHistoryNotices: check history gives notices for this history (a stray file or folder in history/, a leftover temporary name), counted
	// and never named.
	InfoHistoryNotices = "history-notices"
)

// RestoreDueMonths is how long a restore check counts: 13 calendar months (record 0007, rule 26).
const RestoreDueMonths = 13

// ClockSkewTolerance is how far before the adoption a clock may stand before status says that no date can be judged: the clock of the
// machine that adopted the key may have run a little fast, and a correct machine must not show critical right after it. A clock that is
// lost is off by years, not by hours.
const ClockSkewTolerance = personalstate.ClockSkewTolerance

// Within30Days is the time before the end of a key at which it is critical.
const Within30Days = 30 * 24 * time.Hour

// Finding is one finding. ExpiresAt and DaysLeft are for a date: the end of the key, or the day that a restore check is due; days left
// is negative for a date that has passed.
type Finding struct {
	Level Level
	Kind  string
	// Name is fixed, or a name of a ceremony folder that has been through jsonset.Escape.
	Name      string
	ExpiresAt string
	DaysLeft  *int
	// SetupCard is the card of an open attempt of a set-up of a card, and "" for every other finding.
	SetupCard string
	// LoadCard is the card of an open attempt of a load of an encryption key, and "" for every other finding.
	LoadCard string
	// Published is true for a finding of a key that is of the published key, the active one, and not of the adopted key.
	Published bool
	// Key is the label of the main key of a finding of a former key, and "" for every other finding.
	Key string
	// Object is what ends under the published key, as the plan of a renewal names it, escaped; "" for every other
	// finding. NotRenewed is the code of why apply does not renew it, "" when it does.
	Object, NotRenewed string
}

// Waiting is a set-up of a card that stopped, was closed and waits to be finished: a fact, not a finding.
type Waiting struct {
	Card, Serial string
	// Two is true when two sealed files of the newest generation wait, so that no run can finish either.
	Two bool
}

// Info is one information line: a fixed code, and a count for the codes that have one.
type Info struct {
	Code  string
	Count int
	// Kinds are fixed words, for the information that names kinds of things.
	Kinds []string
	// Object and At are what ends first and its end, for a renewal that is due. From is the day from which it is due,
	// for a company's root only.
	Object, At, From string
	// By is the label of the root key, for the information that names one that signed.
	By string
	// KeyFile is true for the information of a renewal that the key file of the adopted key signs, and no root card.
	KeyFile bool
}

// Key is what the verified state says of the adopted key.
type Key struct {
	Label, Fingerprint string
	Created, End       time.Time
	// HasEnd is false for a certificate that states no end; End is then the zero time.
	HasEnd bool
	// Revoked is true when the certificate carries a revocation of the key: its end is then no day to act on.
	Revoked bool
	// Test is true for a test key.
	Test bool
	// UserIDs are the live user IDs. They are personal data, and bytes of the certificate: shown only escaped.
	UserIDs []string
	// Subkeys are the subkeys of the certificate, in its order. They are facts: no finding is made from the end of a subkey yet.
	Subkeys []personalstate.Subkey
	// Ceremonies are the completed ceremonies of the key in the order of the history, each with the trust set that it wrote: the adoption, and then
	// each change. The last one is the one in use.
	Ceremonies []personalstate.Set
}

// History is the count of ceremony records and the first eight characters of the end, as check history prints them.
type History struct {
	Records  int
	EndEight string
}

// Closed is an attempt that a closing record settled, as a fact: the ceremony and the reason that the person gave. Both are bytes of the
// bundle, and are shown only escaped.
type Closed struct {
	Ceremony string
	Reason   string
	// Set is the folder name, without trust/, of the trust set of the stopped run that the closing record lists: a CLOSED SET, which stands in the bundle and is
	// not in use. It is "" when the record lists none.
	Set string
	// Birth says that the attempt was a birth of main keys: its set is a part of a set of several keys, and a root
	// card may hold a key of it.
	Birth bool
	// Due says that a root card may still hold a key of this attempt: no birth was finished since.
	Due bool
}

// Restore is the newest report that counts.
type Restore struct {
	FinishedAt time.Time
}

// Result is what a bundle says is due.
type Result struct {
	// NoEarlierKey is true for the bundle of a person who had no key before (record 0027). It changes words only.
	NoEarlierKey bool
	// Software is true for the bundle of a key for software ([wanted.SoftwareRoot]), which has no key of a person. It changes words only.
	Software bool
	// Company is what the bundle says of a company's root, and nil for every other bundle. Key and what is of a
	// personal key are then empty.
	Company *Company
	// Key is nil unless the state of the adopted key was verified.
	Key *Key
	// History is nil unless the history is clean.
	History *History
	// MainKeys are the main keys of a bundle that holds several (record 0008, rule 19), by label, and nil for a bundle
	// with one key. Key is then the active one.
	MainKeys []personalstate.MainKey
	// CloudKeys are the keys in the cloud key service of the signing keys below them, by the fingerprint of the subkey, as the history names them.
	CloudKeys map[string]string
	// RenewFrom are the days from which a renewal of a person's keys is due, in no order: that of the first end of what
	// apply renews, and that of the visit of the standby's card. It is empty when the wanted files could not be judged. A
	// company's root has its day in [Company.State].
	RenewFrom []time.Time
	// Due is what is due under the published key, and Retirement the retirement rule of the adopted key: facts, set only
	// with MainKeys and when the clock can judge a date. Retirement is nil when the adopted key is revoked already.
	Due        *personalstate.Due
	Retirement *personalstate.Retirement
	// Restore is nil unless a report counts.
	Restore *Restore
	// Closed are the attempts that a closing record settled, in the order of the history; they are facts, not findings.
	Closed []Closed
	// Waiting are the closed set-ups of cards that wait to be finished, in the order of the card names. They are facts.
	Waiting []Waiting
	// Cards say of each card whether it holds the current encryption key, in the order of the card names. They are facts.
	Cards []CardKey
	// Lost are the cards whose subkeys were revoked, in the order of their serials. They are facts.
	Lost []Lost
	// CardNames are the names of the card files by serial number, for words that name a card.
	CardNames map[string]string
	// Findings are the findings, highest level first.
	Findings []Finding
	// Info are the information lines, in a fixed order.
	Info []Info
}

// Highest is the highest level of the findings, or "" when there is none.
func (r *Result) Highest() Level {
	if len(r.Findings) == 0 {
		return ""
	}
	return r.Findings[0].Level
}

// ErrNotPersonal marks a bundle that status is not built for.
var ErrNotPersonal = personalstate.ErrNotPersonal

// Input is what [Judge] judges: the verified state, or the error that says why there is none, and the reports of the restore check.
type Input struct {
	State   *personalstate.State
	Err     *personalstate.Error
	Reports *drills.Listing
	// ReportsUnreadable is true when the folder of the reports could not be read: Reports is then nil, and status says that it does not
	// know when a copy was last checked.
	ReportsUnreadable bool
	// Setups names the card of each open attempt that is of a set-up of a card, by the folder of the ceremony.
	Setups map[string]string
	// Loads names the card of each open attempt that is of a load of an encryption key, by the folder of the ceremony.
	Loads map[string]string
	// NoEarlierKey is true when the root file says that the person had no key before. It is read when State is nil: the state knows it.
	NoEarlierKey bool
}

// rootSaysNoEarlierKey reports whether the root file of a bundle whose state could not be read says that the person had no key before (record 0027).
// A file that cannot be read says nothing, and the words are then those of every bundle.
func rootSaysNoEarlierKey(fsys fsx.FS) bool {
	roots, err := wanted.ListRoots(fsys)
	return err == nil && slices.ContainsFunc(roots, func(r *wanted.Root) bool {
		return r.Valid() && slices.ContainsFunc(r.Keys(), func(k wanted.Key) bool { return k.First })
	})
}

// Run reads the bundle that fsys reads and judges it at the time now. It writes nothing. A fault of the run (a read that failed, a
// limit, the context) is an error; so is a bundle that is not personal, which is [ErrNotPersonal].
func Run(ctx context.Context, fsys fsx.FS, now time.Time) (*Result, error) {
	// A company's bundle is judged first: the readers of a personal state do not read its records.
	if res, err := judgeCompany(ctx, fsys, now.UTC()); res != nil || err != nil {
		return res, err
	}
	st, err := personalstate.Read(ctx, fsys)
	in := Input{State: st}
	if err != nil && !errors.As(err, &in.Err) {
		return nil, err
	}
	if in.Reports, err = drills.ListRestore(fsys, 0); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		// a folder of reports that cannot be read does not hide what the rest of the bundle says
		in.Reports, in.ReportsUnreadable = nil, true
	}
	switch {
	case in.State != nil:
		in.Setups, in.Loads = openCards(fsys, in.State.Unfinished)
	case in.Err != nil:
		in.Setups, in.Loads = openCards(fsys, in.Err.Unverified.Unfinished)
		in.NoEarlierKey = rootSaysNoEarlierKey(fsys)
	}
	res, err := Judge(in, now)
	if err != nil {
		return nil, err
	}
	res.Software = wanted.IsSoftware(fsys) || ceremony.SoftwareKey(in.State)
	if res.Software {
		res.Due = nil // a key for software may have no key below it, and it never has an encryption key
	}
	if in.State != nil {
		for fingerprint, place := range in.State.SubkeyDelegations() {
			if place.KeyARN == "" {
				continue
			}
			if res.CloudKeys == nil {
				res.CloudKeys = map[string]string{}
			}
			res.CloudKeys[fingerprint] = place.KeyARN
		}
	}
	res.CardNames = cardNames(fsys)
	res.nameLost(fsys)
	res.liveOnLost(fsys, in.State, now)
	if err := res.judgeRenewal(ctx, fsys, in.State, now.UTC()); err != nil {
		return nil, err
	}
	slices.SortStableFunc(res.Findings, func(a, b Finding) int { return cmp.Compare(b.Level.rank(), a.Level.rank()) })
	return res, nil
}

// cardNames reads the names of the card files by serial number. A file that cannot be read names nothing.
func cardNames(fsys fsx.FS) map[string]string {
	names, err := wanted.ListCardNames(fsys)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, name := range names {
		if card, err := wanted.LoadCard(fsys, name); err == nil {
			out[card.SerialKey()] = name
		}
	}
	return out
}

// maxSetupsLooked is the most open attempts whose plans are read to say that they are set-ups of cards.
const maxSetupsLooked = 8

// openCards reads the plan of each open attempt, and names the card of each that is the set-up of a card, and of each that is a load of an encryption
// key. An attempt that cannot be read, or whose plan is not the one that it names, is left out: the words of a plain attempt are then said for it.
func openCards(fsys fsx.FS, folders []string) (setups, loads map[string]string) {
	setups, loads = map[string]string{}, map[string]string{}
	for _, folder := range folders[:min(len(folders), maxSetupsLooked)] {
		b, err := fsx.ReadFile(fsys, "history/"+folder+"/"+files.AttemptFile)
		if err != nil {
			continue
		}
		attempt, err := files.ReadAttempt(b)
		if err != nil || attempt.Ceremony != folder {
			continue
		}
		if b, err = fsx.ReadFile(fsys, "history/"+folder+"/"+files.PlanFile); err != nil || files.Digest(b) != attempt.PlanSHA256 {
			continue
		}
		switch plan, err := files.ReadPlan(b); {
		case err != nil:
		case plan.CardSetup != nil:
			setups[folder] = plan.CardSetup.Card
		case plan.CardLoad != nil:
			loads[folder] = plan.CardLoad.Card
		}
	}
	return setups, loads
}

// waitingSetups are the cards whose sealed files only closing records list: their set-ups stopped and wait to be finished.
func waitingSetups(f *personalstate.Facts) []Waiting {
	if f == nil {
		return nil
	}
	var out []Waiting
	for id, sealed := range f.Cards {
		var newest int64
		count := 0
		for _, c := range sealed.Candidates {
			switch {
			case c.Generation > newest:
				newest, count = c.Generation, 1
			case c.Generation == newest:
				count++
			}
		}
		if count > 0 {
			out = append(out, Waiting{Card: id.Name, Serial: id.Serial, Two: count > 1})
		}
	}
	slices.SortFunc(out, func(a, b Waiting) int { return cmp.Or(cmp.Compare(a.Card, b.Card), cmp.Compare(a.Serial, b.Serial)) })
	return out
}

// Judge judges the input at the time now, which the caller reads once from its clock.
func Judge(in Input, now time.Time) (*Result, error) {
	now = now.UTC()
	res := &Result{NoEarlierKey: in.NoEarlierKey}
	if in.State != nil {
		res.NoEarlierKey = in.State.NoEarlierKey
	}
	var unfinished []string
	switch {
	case in.State != nil:
		unfinished = in.State.Unfinished
		res.History = historyOf(in.State.Records, in.State.Last)
		res.addClosed(in.State.Closed)
		res.Waiting = waitingSetups(in.State.Facts)
	case in.Err == nil:
		return nil, errors.New("status: there is no state and no error to judge")
	default:
		u := in.Err.Unverified
		unfinished = u.Unfinished
		res.addClosed(u.Closed)
		switch in.Err.Stage {
		case personalstate.StageHistory:
			if in.Err.Report != nil {
				for _, code := range in.Err.Report.Reasons() {
					res.add(Critical, KindHistory, jsonset.Escape(string(code)), nil, time.Time{})
				}
			}
			if len(res.Findings) == 0 {
				res.add(Critical, KindHistory, NameOrder, nil, time.Time{})
			}
		case personalstate.StageApplicable:
			if errors.Is(in.Err, personalstate.ErrNotPersonal) {
				return nil, in.Err
			}
			res.History = historyOf(u.Records, u.Last)
			switch {
			case errors.Is(in.Err, personalstate.ErrTooManyApplies):
				res.add(Alert, KindHistory, NameHistoryTooLong, nil, time.Time{})
			case u.CompletedApplies > 0 || errors.Is(in.Err, personalstate.ErrNotJudged):
				res.add(Alert, KindRoot, NameKeyNotJudged, nil, time.Time{})
			default:
				if u.FilesStand {
					res.add(Critical, KindHistory, NameFilesStand, nil, time.Time{})
				}
				res.Info = append(res.Info, Info{Code: InfoNoAdoption})
			}
		default:
			res.History = historyOf(u.Records, u.Last)
			res.add(Critical, KindRoot, NameKeyUnverified, nil, time.Time{})
		}
	}
	names := slices.Clone(unfinished)
	slices.Sort(names)
	for _, n := range names {
		res.add(Critical, KindAttempt, jsonset.Escape(n), nil, time.Time{})
		res.Findings[len(res.Findings)-1].SetupCard = in.Setups[n]
		res.Findings[len(res.Findings)-1].LoadCard = in.Loads[n]
	}
	if st := in.State; st != nil {
		// A clock before the adoption cannot judge a date: the facts, the attempts and what needs no date stay.
		dated := !now.Before(st.AdoptedAt.Add(-ClockSkewTolerance))
		if !dated {
			res.add(Critical, KindRoot, NameClockBefore, nil, time.Time{})
		}
		if err := res.judgeKey(st, now, dated); err != nil {
			return nil, err
		}
		res.judgeCards(st)
		res.judgeLost(st)
		res.Waiting = slices.DeleteFunc(res.Waiting, func(w Waiting) bool { return st.LostCard(w.Serial) })
		if err := res.judgeMainKeys(st, now, dated); err != nil {
			return nil, err
		}
		switch {
		case in.ReportsUnreadable:
			res.add(Notice, KindDrill, NameDrillsUnreadable, nil, time.Time{})
		case dated && !st.NoEarlierKey:
			// a restore check opens the key file, which holds the adopted key; with no earlier key there is no key file
			a := st.Adopted()
			if err := res.judgeRestore(st.AdoptedState(), a != nil && a.Revoked && a.Ended, in.Reports, now); err != nil {
				return nil, err
			}
		}
	} else if in.ReportsUnreadable {
		res.add(Notice, KindDrill, NameDrillsUnreadable, nil, time.Time{})
	}
	res.countFiles(in.Reports)
	notices := 0
	switch {
	case in.State != nil:
		notices = in.State.HistoryNotices
	case in.Err != nil:
		notices = in.Err.Unverified.HistoryNotices
	}
	if notices > 0 {
		res.Info = append(res.Info, Info{Code: InfoHistoryNotices, Count: notices})
	}
	slices.SortStableFunc(res.Findings, func(a, b Finding) int { return cmp.Compare(b.Level.rank(), a.Level.rank()) })
	return res, nil
}

// addClosed notes the attempts that a closing record settled.
func (r *Result) addClosed(list []personalstate.ClosedAttempt) {
	for _, c := range list {
		r.Closed = append(r.Closed, Closed{Ceremony: c.Ceremony, Reason: c.Reason, Set: c.Set, Birth: c.Birth, Due: c.Birth && !c.Settled})
	}
}

// historyOf is the history facts as check history prints them.
func historyOf(records int, last string) *History {
	h := &History{Records: records}
	if len(last) >= 8 {
		h.EndEight = last[:8]
	}
	return h
}

// judgeMainKeys adds the facts of a bundle with several main keys, and the findings of the keys that are not the active
// one; judgeKey made those of the active one. What is due and the retirement rule are facts: no finding is made of them,
// but for a standby that is due.
func (r *Result) judgeMainKeys(st *personalstate.State, now time.Time, dated bool) error {
	if !st.SeveralKeys() {
		return nil
	}
	r.MainKeys = slices.Clone(st.MainKeys)
	published := st.Published() != nil && st.Published().Active
	for i := range r.Findings {
		if r.Findings[i].Kind == KindRoot {
			r.Findings[i].Published = published
		}
	}
	if dated {
		r.Due = st.DueUnderPublished(now)
		var err error
		if r.Retirement, err = st.RetirementAt(now); err != nil {
			return err
		}
	}
	for i := range st.MainKeys {
		if k := &st.MainKeys[i]; !k.Active {
			if err := r.judgeOtherKey(st, k, now, dated); err != nil {
				return err
			}
		}
	}
	if st.StandbyDue() {
		r.add(Alert, KindRoot, NameStandbyDue, nil, time.Time{})
	}
	return nil
}

// judgeOtherKey makes the findings of a main key that is not the active one. A revoked key has no finding of its end.
// The adopted key that is revoked as superseded or retired has none once the published key has taken its place, and the
// one that revoke ended, as compromised too, has none once nothing is missing under the published key (record 0007,
// rule 11); when dated is false neither can be told. A former key, which is revoked, has a finding until sign, authenticate and
// encrypt are live under the published key: critical for a compromised one. The standby of a key that a new pair replaced has
// none, of its end or of its revocation: it never takes over, and status itself asks the person to end it (record 0035, rule 9).
func (r *Result) judgeOtherKey(st *personalstate.State, k *personalstate.MainKey, now time.Time, dated bool) error {
	if st.LeftByPair(k) || k.Revoked && settledBefore(st, k) {
		return nil
	}
	if k.Role == personalstate.RoleFormer {
		if dated && st.NothingMissingUnderPublished(now) {
			return nil
		}
		level := Alert
		if k.Reason == openpgp.Compromised.Text {
			level = Critical
		}
		r.add(level, KindRoot, NameFormerKeyRevoked, nil, time.Time{})
		r.Findings[len(r.Findings)-1].Key = k.Label
		return nil
	}
	names := endNames{NameStandbyKeyNoEnd, NameStandbyKeyEnded, NameStandbyKeyEnds}
	revoked := NameStandbyKeyRevoked
	switch k.Role {
	case personalstate.RoleAdopted:
		names = endNames{NameAdoptedKeyNoEnd, NameAdoptedKeyEnded, NameAdoptedKeyEnds}
		revoked = NameAdoptedKeyRevoked
	case personalstate.RoleReplaced: // it is never revoked: see [personalstate.RoleReplaced]
		names = endNames{NameReplacedKeyNoEnd, NameReplacedKeyEnded, NameReplacedKeyEnds}
	}
	if !k.Revoked {
		return r.judgeEnd(names, k.End, k.HasEnd, now, dated)
	}
	level := Alert
	if k.Role == personalstate.RoleAdopted {
		// revoke takes compromised and superseded only. The day of the overlap does not count: a stolen key ends on any
		// day, and for the other the person may have given another day in place of the recorded one.
		if dated && k.Ended && st.NothingMissingUnderPublished(now) {
			return nil
		}
		switch k.Reason {
		case openpgp.Compromised.Text:
			level = Critical
		case openpgp.Superseded.Text, openpgp.Retired.Text:
			if dated {
				replaced, err := st.ReplacedAt(now)
				if err != nil || replaced {
					return err
				}
			}
		}
	}
	r.add(level, KindRoot, revoked, nil, time.Time{})
	return nil
}

// settledBefore reports whether the published key came in the place of another key than the earlier published key k: it neither took over from k nor
// replaced it. What ended with k was settled under the key that did, and is no work of the published key of now.
func settledBefore(st *personalstate.State, k *personalstate.MainKey) bool {
	p := st.Published()
	if p == nil || k.Role != personalstate.RoleAdopted && k.Role != personalstate.RoleFormer || k.Label == p.VouchedBy {
		return false
	}
	replaces := st.PublishedReplaces()
	return replaces != nil && replaces.Label != k.Label
}

// add appends a finding; a date is given with its time.
func (r *Result) add(level Level, kind, name string, daysLeft *int, at time.Time) {
	f := Finding{Level: level, Kind: kind, Name: name, DaysLeft: daysLeft}
	if !at.IsZero() {
		f.ExpiresAt = at.UTC().Format(time.RFC3339)
	}
	r.Findings = append(r.Findings, f)
}

// daysUntil is the whole days from now to at, rounded down, negative for a date that has passed. It is computed from whole seconds as integers,
// so it is right for every date that a time can hold: a duration saturates at about 292 years.
func daysUntil(now, at time.Time) *int {
	const day = 24 * 60 * 60
	secs := at.Unix() - now.Unix()
	if at.Nanosecond() < now.Nanosecond() {
		secs-- // the fraction of a second goes below the whole seconds: round down
	}
	days := secs / day
	if secs%day < 0 {
		days--
	}
	out := int(days)
	return &out
}

// judgeKey makes the facts of the key and the findings of its end (record 0007, rule 18): notice within 6 calendar months, alert within
// 3, critical within 30 days or past. A certificate that states no end and one that is revoked are critical. When dated is false (the clock
// is before the adoption) no date is judged and only what needs no date is said.
func (r *Result) judgeKey(st *personalstate.State, now time.Time, dated bool) error {
	r.Key = &Key{Label: st.Label, Fingerprint: st.Fingerprint, Created: st.Created, End: st.End, HasEnd: st.HasEnd, Revoked: st.Revoked, Test: st.Test, UserIDs: slices.Clone(st.UserIDs),
		Subkeys: slices.Clone(st.Subkeys), Ceremonies: slices.Clone(st.Sets)}
	if st.Revoked {
		r.add(Critical, KindRoot, NameKeyRevoked, nil, time.Time{})
	}
	return r.judgeEnd(endNames{NameKeyNoEnd, NameKeyEnded, NameKeyEnds}, st.End, st.HasEnd, now, dated)
}

// endNames are the names of the findings of the end of one key.
type endNames struct{ noEnd, ended, ends string }

// judgeEnd makes the finding of the end of one key.
func (r *Result) judgeEnd(names endNames, end time.Time, hasEnd bool, now time.Time, dated bool) error {
	if !hasEnd {
		r.add(Critical, KindRoot, names.noEnd, nil, time.Time{})
		return nil
	}
	if !dated {
		return nil
	}
	m3, err := pki.AddMonths(now, 3)
	if err != nil {
		return fmt.Errorf("status: the clock gives a time that cannot be judged: %w", err)
	}
	m6, err := pki.AddMonths(now, 6)
	if err != nil {
		return fmt.Errorf("status: the clock gives a time that cannot be judged: %w", err)
	}
	switch {
	case !end.After(now):
		r.add(Critical, KindRoot, names.ended, daysUntil(now, end), end)
	case !end.After(now.Add(Within30Days)):
		r.add(Critical, KindRoot, names.ends, daysUntil(now, end), end)
	case !end.After(m3):
		r.add(Alert, KindRoot, names.ends, daysUntil(now, end), end)
	case !end.After(m6):
		r.add(Notice, KindRoot, names.ends, daysUntil(now, end), end)
	}
	return nil
}

// judgeRestore counts the reports of the restore check. A report counts only when it is valid, its outcome is passed, its fingerprint is
// the verified fingerprint of the adopted key, its last digest is the digest of a record of this bundle's chain, and it did not finish after
// the clock. The newest report that counts is a notice when the clock is after the date 13 calendar months after its finished_at; with none, there is
// information until the clock is after the date 13 calendar months after the adoption, and then a notice. A newer report for this key that failed or is incomplete is a notice too.
// For a key that the person ended with revoke, ended, the newest report that counts stays a fact and no check is due: its key file signs nothing
// any more and opens no old mail.
func (r *Result) judgeRestore(st *personalstate.State, ended bool, reports *drills.Listing, now time.Time) error {
	// counted is the newest report that counts; unsettled is the newest valid report for this key that is not passed. A report that does not
	// count (its last digest is no record of this chain) never hides anything: it is neither of the two.
	var counted, unsettled *time.Time
	if reports != nil {
		for _, e := range reports.Entries {
			rep := e.Report
			if rep == nil || rep.Fingerprint == "" || rep.Fingerprint != st.Fingerprint {
				continue
			}
			at, err := time.Parse(time.RFC3339, rep.FinishedAt)
			if err != nil || at.After(now) {
				continue
			}
			switch {
			case rep.Outcome != files.ReportPassed:
				if unsettled == nil || at.After(*unsettled) {
					unsettled = &at
				}
			case slices.Contains(st.Chain, rep.LastRecordSHA256) && (counted == nil || at.After(*counted)):
				counted = &at
			}
		}
	}
	if counted != nil {
		r.Restore = &Restore{FinishedAt: counted.UTC()}
	}
	if ended {
		return nil
	}
	// One direction only: the date is 13 calendar months after the report (or after the adoption), the date that the finding prints, and a
	// report is old when the clock is after that date. A date that no time can hold is not reached.
	switch {
	case counted != nil:
		due, ok, err := restoreDue(*counted)
		if err != nil {
			return err
		}
		if ok && now.After(due) {
			r.add(Notice, KindDrill, NameDrillOld, daysUntil(now, due), due)
		}
	default:
		due, ok, err := restoreDue(st.AdoptedAt)
		if err != nil {
			return err
		}
		if !ok || !now.After(due) {
			r.Info = append(r.Info, Info{Code: InfoNoRestoreCheck})
		} else {
			r.add(Notice, KindDrill, NameDrillMissing, daysUntil(now, due), due)
		}
	}
	if unsettled != nil && (counted == nil || unsettled.After(*counted)) {
		r.add(Notice, KindDrill, NameDrillFailed, nil, time.Time{})
	}
	return nil
}

// restoreDue is the date 13 calendar months after from. It is not ok when that date is beyond the years that a time of a certificate holds,
// and then no clock is after it.
func restoreDue(from time.Time) (due time.Time, ok bool, err error) {
	due, err = pki.AddMonths(from, RestoreDueMonths)
	switch {
	case err == nil:
		return due, true, nil
	case errors.Is(err, pki.ErrParams) && from.UTC().Year() >= 1 && from.UTC().Year() <= 9999:
		return time.Time{}, false, nil
	}
	return time.Time{}, false, err
}

// countFiles says in one line how many files of drills/ are not valid reports, and how many names were not read; their names are never
// shown.
func (r *Result) countFiles(l *drills.Listing) {
	if l == nil {
		return
	}
	n := len(l.Other) + l.OtherOmitted
	for _, e := range l.Entries {
		if e.Report == nil {
			n++
		}
	}
	if n > 0 {
		r.Info = append(r.Info, Info{Code: InfoDrillsNotReports, Count: n})
	}
	if l.Omitted > 0 {
		r.Info = append(r.Info, Info{Code: InfoDrillsNotRead, Count: l.Omitted})
	}
}
