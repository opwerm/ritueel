package ceremony

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file finds that the day of a root key of a company is over, and says what holds that key (record 0007, rules 5, 8
// and 9; record 0019, rules 13 to 15). The day is that of the key that replaces it, or the one that the person wrote at
// the key itself with a reason. The end runs alone, after a request, a new root key and a renewal. What holds a key never
// holds a renewal.

// CompanyKeyEnd is an active root key of a company that ritueel.yaml gives an end, and what holds it.
type CompanyKeyEnd struct {
	// Label is the key, and ReplacedBy the active key that was added to take its place, or "".
	Label, ReplacedBy string
	// Day is the day that counts, at 00:00 UTC. Over is true once that day is over: the end is then due.
	Day  time.Time
	Over bool
	// Moved is true when the day is that of retire_on, and Reason is then its reason.
	Moved  bool
	Reason string
	// Obstacles are the reasons why the key does not end now, without the one that its day is not over.
	Obstacles []keyend.Obstacle
}

// CompanyRetiredKey is a root key of a company that a completed ceremony ended in good order.
type CompanyRetiredKey struct {
	// Label and Card are the key and its card file, and ReplacedBy the key that took its place, or "".
	Label, Card, ReplacedBy string
	// Ceremony is the ceremony that ended it.
	Ceremony string
}

// dueCompanyRetire is the end of a root key as Find judged it: the plan without what depends on the ceremony time.
type dueCompanyRetire struct {
	CompanyKeyEnd
	plan     files.CompanyRetirePlan
	sequence int64
	// set is the newest completed trust set, which the ceremony starts from. in is the input of the ceremony without its
	// time, its sequence and the end of the history.
	set *dueCompanyRenewal
	in  CompanyRetireIn
	// fsys and st are the bundle and its history, from which the entries of the next CRLs are read.
	fsys fsx.FS
	st   *history.State
}

// RetiresCompanyKey reports whether this apply ends a root key of a company.
func (f *Found) RetiresCompanyKey() bool {
	return f != nil && f.company != nil && f.company.retire != nil
}

// addingOf is the plan of the ceremony that added the key of the label, or nil: also for a key of the birth.
func (p companyPast) addingOf(label string) *files.CompanyAddPlan {
	if i := slices.IndexFunc(p.added, func(a *files.CompanyAddPlan) bool { return a.Key.Label == label }); i >= 0 {
		return p.added[i]
	}
	return nil
}

// replacesFault is what is wrong with replaces and overlap_until at the entry of a root key that is made. It holds the end of
// the key held, and the adding of a root key. It never stops a renewal or an intermediate.
type replacesFault struct {
	// held is the active key whose end it holds, or "" when the entry names a key that this company never had.
	held string
	keyend.Obstacle
}

// text is the fault in one line, for a person.
func (f replacesFault) text() string { return f.Why + " " + f.Do }

// madeReplaces holds replaces and overlap_until of each key that is made to the ceremony that added it, while the key that
// it replaces still signs. The holder may name a later day (record 0007, rule 5); an earlier end has a day and a reason of
// its own, at the key that ends. After the end the two members say nothing more, whether the entry of the ended key is
// there or not.
func madeReplaces(past companyPast, s *wanted.Settings) (faults []replacesFault) {
	add := func(held, code, why, do string) {
		faults = append(faults, replacesFault{held: held, Obstacle: keyend.Obstacle{Code: code, Why: why, Do: do}})
	}
	for _, e := range s.RootKeys() {
		if !past.isActive(e.Label) {
			continue
		}
		was, until := "", ""
		if a := past.addingOf(e.Label); a != nil {
			was, until = a.Replaces, a.OverlapUntil
		}
		switch other := e.Replaces != "" && e.Replaces != was; {
		case other && past.isActive(e.Replaces):
			add(e.Replaces, keyend.TargetRequired, fmt.Sprintf("Root key %s was not made to replace %s, and the history holds that.", e.Label, e.Replaces),
				fmt.Sprintf("Remove replaces and overlap_until at the entry of %s. To end %s, write retire_on and retire_reason at its own entry.", e.Label, e.Replaces))
		case other && !slices.ContainsFunc(past.keys(), func(k files.CompanyKeyPlan) bool { return k.Label == e.Replaces }):
			add("", keyend.TargetRequired, fmt.Sprintf("Root key %s names %s in replaces, and this company never had a root key %s.", e.Label, e.Replaces, e.Replaces),
				fmt.Sprintf("Remove replaces and overlap_until at the entry of %s, or write there what its ceremony recorded.", e.Label))
		}
		switch {
		case was == "" || !past.isActive(was):
		case e.Replaces != was:
			add(was, keyend.TargetRequired, fmt.Sprintf("Root key %s was made to replace %s until %s, and its entry in ritueel.yaml does not say so any more.", e.Label, was, until),
				fmt.Sprintf("Write replaces: %s and overlap_until: \"%s\", or a later day, at the entry of %s.", was, until, e.Label))
		case e.OverlapUntil.String() < until: // two days of this form are in the order of their texts
			add(was, keyend.OverlapOpen, fmt.Sprintf("overlap_until of root key %s is %s, and the ceremony that made it recorded %s.", e.Label, e.OverlapUntil, until),
				fmt.Sprintf("Write that day or a later one. To end %s earlier, write retire_on and retire_reason at its own entry.", was))
		}
	}
	return faults
}

// namedEnd is the end of an active root key, as the wanted files name it. When an entry does not say any more what the
// ceremony of its key recorded, it is what that ceremony recorded.
type namedEnd struct {
	CompanyKeyEnd
	own wanted.CompanyKey
	// until is the day of the overlap, also when the person moved the end to another day.
	until time.Time
}

// namedEnds are the active root keys that have an end, in label order. Nothing is judged: Over and Obstacles are not set.
func namedEnds(past companyPast, s *wanted.Settings) (out []namedEnd) {
	entries := s.RootKeys()
	for _, k := range past.active() {
		i := slices.IndexFunc(entries, func(e wanted.CompanyKey) bool { return e.Label == k.Label })
		if i < 0 {
			continue
		}
		own := entries[i]
		d := namedEnd{own: own, CompanyKeyEnd: CompanyKeyEnd{Label: k.Label, Day: own.RetireOn.Time(), Moved: !own.RetireOn.IsZero(), Reason: own.RetireReason}}
		for _, e := range entries {
			if !past.isActive(e.Label) {
				continue
			}
			var day time.Time // of this entry, for this key
			if e.Replaces == k.Label {
				day = e.OverlapUntil.Time()
			}
			if a := past.addingOf(e.Label); a != nil && a.Replaces == k.Label {
				d.ReplacedBy = e.Label
				// the reader of plans holds the day to its form
				if recorded, err := time.Parse(time.DateOnly, a.OverlapUntil); err == nil && day.Before(recorded) {
					day = recorded
				}
			}
			if !day.IsZero() {
				d.until = day
			}
		}
		if d.Day.IsZero() {
			d.Day = d.until
		}
		if !d.Day.IsZero() {
			out = append(out, d)
		}
	}
	return out
}

// companyKeyEnds are the active root keys that have an end in the wanted files, in label order, each judged at the time at.
// r is the newest completed trust set. With an error the ends are those whose day is known, and what holds them is not judged.
func companyKeyEnds(fsys fsx.FS, s *wanted.Settings, past companyPast, r *dueCompanyRenewal, at time.Time) ([]*dueCompanyRetire, error) {
	if past.made == nil {
		return nil, nil // a root in the cloud key service has one key, which does not end while the root is used
	}
	var out []*dueCompanyRetire
	for _, e := range namedEnds(past, s) {
		d := &dueCompanyRetire{set: r, CompanyKeyEnd: e.CompanyKeyEnd}
		now, _ := keyend.OverlapAt(d.Label, d.ReplacedBy, d.Day, at)
		d.Over = now.Over
		d.in = CompanyRetireIn{Name: r.name, Address: r.address, Test: r.test, CertificateOnly: r.certificateOnly, Entries: r.entries,
			Earlier: r.earlier, DeadNumbers: r.dead, Label: d.Label, ReplacedBy: d.ReplacedBy, OverlapUntil: e.until, RetireOn: e.own.RetireOn.Time(), Reason: d.Reason}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, nil
	}
	previous, err := readSetFiles(fsys, r.setDir)
	if err != nil {
		return out, err
	}
	delegations, err := wanted.ListDelegations(fsys, s)
	if err != nil {
		return out, companyFileRefused(err)
	}
	var declared []CompanyDeclared
	for _, d := range delegations {
		declared = append(declared, CompanyDeclared{Name: d.Name, Type: string(d.Type)})
	}
	answers, faults := answersOf(fsys, past.signed), madeReplaces(past, s)
	for _, d := range out {
		d.in.Previous, d.in.Declared, d.in.Answers, d.in.NeedsRead = previous, declared, answers, true
		in := d.in
		in.Time = at
		answer, err := JudgeCompanyRetire(in)
		if err != nil {
			return out, fmt.Errorf("the newest trust set cannot be read for the end of a root key, and nothing was written: %w", err)
		}
		d.Obstacles = slices.DeleteFunc(slices.Clone(answer.Obstacles), func(o keyend.Obstacle) bool { return !d.Over && o.Code == keyend.OverlapOpen })
		d.addFaults(faults)
	}
	return out, nil
}

// addFaults adds what is wrong with replaces in the wanted files to what holds this key, before what depends on it. Such a
// fault says better than the rule of the same code why no key replaces this one.
func (d *dueCompanyRetire) addFaults(faults []replacesFault) {
	var own []keyend.Obstacle
	for _, f := range faults {
		if f.held == d.Label {
			own = append(own, f.Obstacle)
		}
	}
	if slices.ContainsFunc(own, func(o keyend.Obstacle) bool { return o.Code == keyend.TargetRequired }) {
		d.Obstacles = slices.DeleteFunc(d.Obstacles, func(o keyend.Obstacle) bool { return o.Code == keyend.TargetRequired })
	}
	at := slices.IndexFunc(d.Obstacles, func(o keyend.Obstacle) bool { return o.Code == keyend.StillNeeded })
	if at < 0 {
		at = len(d.Obstacles)
	}
	d.Obstacles = slices.Insert(d.Obstacles, at, own...)
}

// answersOf are the certificates that completed ceremonies gave. One that cannot be read has no bytes, which holds the key.
func answersOf(fsys fsx.FS, signed []pastIntermediate) (out []CompanyAnswer) {
	for _, q := range signed {
		a := CompanyAnswer{Delegation: q.DelegationName(), Path: files.AnswerPaths(q.Stem)[0]}
		if data, err := fsx.ReadFileMax(fsys, a.Path, maxAnswerCertificate); err == nil {
			a.Certificate = data
		}
		out = append(out, a)
	}
	return out
}

// maxAnswerCertificate is the most bytes of the certificate of an answer that is read.
const maxAnswerCertificate = 64 << 10

// readSetFiles reads every file of a trust set by its name in it. A file that this program does not know is read too: it
// holds a key that is to end.
func readSetFiles(fsys fsx.FS, dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	var read func(sub string) error // sub is empty, or a folder with its slash
	read = func(sub string) error {
		ents, err := fsx.ReadDir(fsys, strings.TrimSuffix(dir+"/"+sub, "/"))
		if err != nil {
			return fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", jsonset.EscapeExact(dir), err)
		}
		for _, e := range ents {
			name := sub + e.Name()
			switch {
			case fsx.HasTempPrefix(e.Name()):
				continue
			case e.IsDir() && name == personalset.VouchesDir:
				if err := read(name + "/"); err != nil {
					return err
				}
				continue
			case e.IsDir():
				out[name] = nil
				continue
			}
			if out[name], err = fsx.ReadFile(fsys, dir+"/"+name); err != nil {
				return fmt.Errorf("%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(dir+"/"+name), err)
			}
		}
		return nil
	}
	return out, read("")
}

// CompanyKeyEnds are the active root keys that ritueel.yaml gives an end, in label order, with what holds each at the time
// at. It is what status says, by the rules of apply. st is the state of a clean history.
func CompanyKeyEnds(fsys fsx.FS, s *wanted.Settings, st *history.State, at time.Time) ([]CompanyKeyEnd, error) {
	if st == nil || !s.Valid() {
		return nil, errors.New("the history or the settings of the bundle are missing")
	}
	past, err := readCompanyPast(fsys, listedOnly(st))
	if err != nil || past.made == nil {
		return nil, err
	}
	r, err := newestCompanySet(fsys, past.made, st)
	if err != nil {
		return nil, err
	}
	ends, err := companyKeyEnds(fsys, s, past, r, at)
	var out []CompanyKeyEnd
	for _, d := range ends {
		if err != nil { // the day is told also when what depends on the key cannot be read, and that holds the key
			d.Obstacles = []keyend.Obstacle{{Code: keyend.StillNeeded, Do: "Repair what it names, and run ritueel status again.",
				Why: fmt.Sprintf("What depends on %s could not be read: %s.", d.Label, causeText(err))}}
		}
		out = append(out, d.CompanyKeyEnd)
	}
	return out, nil
}

// dayText is the day that counts.
func (e CompanyKeyEnd) dayText() string { return e.Day.UTC().Format(time.DateOnly) }

// held says what holds the key, one string for the key and one for each reason.
func (e CompanyKeyEnd) held() []string {
	lines := []string{fmt.Sprintf("root key %s stays for now: its day %s is over, and it does not end while something holds it", e.Label, e.dayText())}
	for _, o := range e.Obstacles {
		// the name of a file is bytes of the bundle
		lines = append(lines, fmt.Sprintf("  %s: %s %s", o.Code, jsonset.Escape(o.Why), o.Do))
	}
	return lines
}

// endNotes say of each root key whose day is over that it does not end by this apply: what holds it, or that the work first
// comes before it. What cannot be judged is a note too: the end of a key never stops a renewal.
//
// What is wrong with replaces of a made key is a note before the day too, because nobody would see it until then.
func (c *companyTurn) endNotes(first string) (notes []string) {
	ends, err := companyKeyEnds(c.in.FS, c.s, c.past, c.r, c.r.at)
	if err != nil {
		return []string{"whether a root key is to end could not be judged: " + causeText(err)}
	}
	for _, f := range madeReplaces(c.past, c.s) {
		if slices.ContainsFunc(ends, func(d *dueCompanyRetire) bool { return d.Label == f.held && d.Over }) {
			continue // it is among what holds the key
		}
		holds := "no root key is added"
		if f.held != "" {
			holds = fmt.Sprintf("root key %s does not end, and %s", f.held, holds)
		}
		notes = append(notes, fmt.Sprintf("root_keys of ritueel.yaml: %s While this is so, %s; a renewal and a request go on.", f.text(), holds))
	}
	for _, d := range ends {
		switch {
		case !d.Over:
		case len(d.Obstacles) > 0:
			notes = append(notes, d.held()...)
		default:
			notes = append(notes, fmt.Sprintf("root key %s, whose day %s is over, does not end by this apply: %s comes first, and a root key ends alone; run apply again after it", d.Label, d.dayText(), first))
		}
	}
	return notes
}

// findCompanyRetire is Find for a company whose root is made and that has a root key whose day is over. It returns nil when
// there is none, when a renewal is due, when the wanted files ask for another root, and when something holds each such key:
// the renewal says the rest. It plans the end of one key, the first in label order that nothing holds.
func findCompanyRetire(w companyWanted) (*Found, error) {
	in, s, past := w.in, w.s, w.past
	if in.FS == nil || s == nil || past.made == nil {
		return nil, nil
	}
	if _, same := w.asksForMade(); !same {
		return nil, nil
	}
	turn, err := companyTurnOf(w)
	if err != nil {
		return nil, err
	}
	if turn.due() {
		return nil, nil
	}
	ends, err := companyKeyEnds(in.FS, s, past, turn.r, turn.r.at)
	if err != nil {
		return nil, err
	}
	next := slices.IndexFunc(ends, func(d *dueCompanyRetire) bool { return d.Over && len(d.Obstacles) == 0 })
	if next < 0 {
		return nil, nil
	}
	if in.With != "" || in.Reason != "" {
		return nil, &UsageError{Msg: noCompanyRenewalWith}
	}
	due := ends[next]
	if err := due.planOf(past); err != nil {
		return nil, err
	}
	due.fsys, due.st = in.FS, w.st
	if due.sequence, err = nextCompanySequence(in.FS, past); err != nil {
		return nil, err
	}
	found := &Found{Settings: s, State: w.st, company: &dueCompany{made: true, retire: due},
		Applies: []Change{{Change: files.ChangeRetireCompanyKey, Object: due.Label}}}
	if found.Wanted, err = retireWanted(w, due); err != nil {
		return nil, err
	}
	requests, err := requestNames(in.FS)
	if err != nil {
		return nil, err
	}
	for _, name := range requests {
		if !slices.ContainsFunc(past.signed, func(q pastIntermediate) bool { return q.Stem == name }) {
			found.LeavesOut = append(found.LeavesOut, LeftOut{Object: "requests/" + name, Reason: leftOutReason})
		}
	}
	for i, d := range ends {
		switch {
		case i == next || !d.Over:
		case len(d.Obstacles) > 0:
			found.Notes = append(found.Notes, d.held()...)
		default:
			found.Notes = append(found.Notes, fmt.Sprintf("root key %s, whose day %s is over too, does not end by this apply: a root key ends alone; run apply again after it", d.Label, d.dayText()))
		}
	}
	return found, nil
}

// planOf writes the member company_retire without what depends on the ceremony time.
func (d *dueCompanyRetire) planOf(past companyPast) error {
	made := past.made
	d.plan = files.CompanyRetirePlan{CertificateOnly: made.CertificateOnly, Name: made.Name, ReleaseAddress: made.ReleaseAddress, Test: made.Test,
		PreviousSet: d.set.setDir, Label: d.Label, ReplacedBy: d.ReplacedBy, NotSeen: []string{keyend.UnseenMachineTrust}}
	if d.ReplacedBy != "" {
		d.plan.OverlapUntil = d.in.OverlapUntil.Format(time.DateOnly)
	}
	if d.Moved {
		d.plan.RetireOn, d.plan.RetireReason = d.dayText(), d.Reason
	}
	for _, k := range past.active() {
		now, err := readCompanyKey(d.set, k.Label)
		if err != nil {
			return err
		}
		d.plan.Signers = append(d.plan.Signers, files.CompanyRetireSigner{Label: k.Label, X509: now.pin, OpenPGP: now.fingerprint,
			Store: files.StorePIV, Card: k.Card, CardSerial: k.Serial, Row: k.Row})
	}
	return nil
}

// retireWanted are the wanted files that the end of the key is judged by: ritueel.yaml, the root files, the card file of each
// key that signs, and every delegation, because each one may still depend on the key.
func retireWanted(w companyWanted, due *dueCompanyRetire) ([]wanted.File, error) {
	out := []wanted.File{w.s.File}
	for _, c := range w.cards {
		if slices.ContainsFunc(due.plan.Signers, func(k files.CompanyRetireSigner) bool { return k.Card == c.Name }) {
			out = append(out, c.File)
		}
	}
	for _, root := range w.rf.roots {
		out = append(out, root.File)
	}
	delegations, err := wanted.ListDelegations(w.in.FS, w.s)
	if err != nil {
		return nil, companyFileRefused(err)
	}
	for _, d := range delegations {
		out = append(out, d.File)
	}
	slices.SortFunc(out, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// retireIn is the input of the ceremony at the time t. The CRL of each key that stays revokes its cross-certificates for the
// key that ends, from that time on.
func (d *dueCompanyRetire) retireIn(t time.Time, end string) (CompanyRetireIn, error) {
	in := d.in
	in.Time, in.Sequence, in.LastRecordSHA256 = t, d.sequence, end
	in.Previous, in.Entries = maps.Clone(in.Previous), map[string][]pki.CRLEntry{}
	for _, s := range d.plan.Signers {
		if s.Label == d.Label {
			continue
		}
		entries, err := NextCRLEntries(d.fsys, d.st, s.Label, &KeyRevocation{Label: d.Label, At: t, Reason: ReasonCessation})
		if err != nil {
			return in, err
		}
		if len(entries) > 0 {
			in.Entries[s.Label] = entries
		}
	}
	return in, nil
}

// revokedNow are the certificates that the CRLs of the ceremony of in revoke for the first time: the cross-certificates for the
// key that ends, in the order of the labels of the keys that signed them and of their serials.
func (in CompanyRetireIn) revokedNow() (out []files.CompanyRevokedCertificate) {
	for _, by := range slices.Sorted(maps.Keys(in.Entries)) {
		for _, e := range currentEntries(in.Entries[by], in.Time) {
			if e.RevokedAt.Equal(in.Time) {
				out = append(out, files.CompanyRevokedCertificate{By: by, CertificateSerial: e.Serial.Text(16), Until: timeText(e.NotAfter)})
			}
		}
	}
	return out
}

// retiredFromCompany is the member completed of the ceremony that ends a root key. Every key that was active signed the root
// list in it, so it counts for each one that stays (record 0007, rule 16).
func retiredFromCompany(past *companyPast, c companyCompleted) bool {
	r := c.plan.CompanyRetire
	active := past.active()
	if past.made == nil || !slices.EqualFunc(r.Signers, active, func(s files.CompanyRetireSigner, k files.CompanyKeyPlan) bool {
		return s.Label == k.Label && s.CardSerial == k.Serial
	}) {
		return false
	}
	i := slices.IndexFunc(active, func(k files.CompanyKeyPlan) bool { return k.Label == r.Label })
	if i < 0 {
		return false
	}
	past.retired = append(past.retired, CompanyRetiredKey{Label: r.Label, Card: active[i].Card, ReplacedBy: r.ReplacedBy, Ceremony: c.folder})
	delete(past.used, r.Label)
	for _, k := range past.active() {
		past.used[k.Label] = c.at
	}
	return true
}

// spkiOfSigners are the public keys that the X.509 slot of each signer must hold, by label.
func (d *dueCompanyRetire) spkiOfSigners() (map[string][]byte, error) {
	set, err := readCompanySet(d.in)
	if err != nil {
		return nil, fmt.Errorf("the newest trust set cannot be read for the end of a root key, and nothing was written: %w", err)
	}
	out := map[string][]byte{}
	for label, root := range set.roots {
		out[label] = root.RawSubjectPublicKeyInfo
	}
	return out, nil
}
