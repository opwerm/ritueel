package ceremony

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find for a company whose ritueel.yaml has root_keys: the birth of its root on two root cards (record 0003, rule 31), and
// the requests for the card secrets that the birth waits for.

const (
	// maxCompanyCardName is the longest name of a card of a company: its request folder is card-secrets-<card>, and such a name has 63 characters.
	maxCompanyCardName = 50
	// maxSealedAnswer is the most bytes of an answer with card secrets that is read.
	maxSealedAnswer = 64 << 10
	// companyRequestName starts the name of a request for card secrets.
	companyRequestName = "card-secrets-"
	// companyFirstKeyRow is the first row of the keys of a company: row 2 is that of an adoption.
	companyFirstKeyRow = wanted.FirstBundleRow + 1
)

// What the words of the plan of a company's birth say of its kind.
const (
	companyTestNote = "THIS IS A TEST ROOT (TEST ONLY): its names, certificates and armoured files say so; name rehearsal cards only, never the serial of a real card"
	companyRealNote = "THIS IS A REAL ROOT, without the test mark: it is made once, on real root cards"
)

// CardSecretsAsk is a request for the secrets of a root card that the birth of a company's root waits for, or the adding of a
// root key to it.
type CardSecretsAsk struct {
	// Card is the name of the card file.
	Card string
	// NewKey is the label of the root key that is added, and empty at a birth.
	NewKey string
	// Path and Data are the request, and AnswerPath where its answer is expected.
	Path, AnswerPath string
	Data             []byte
	// Stands is true when the request is in the bundle with these bytes.
	Stands bool
}

// dueCompany is the birth of a company's root as Find judged it: the plan without what depends on the ceremony time, or the requests it waits for.
type dueCompany struct {
	plan     files.CompanyBirthPlan
	sequence int64
	asks     []CardSecretsAsk
	// made is true when the history holds the completed birth, so no birth is left to apply.
	made bool
	// renewal is the renewal of the root that is due, or nil.
	renewal *dueCompanyRenewal
	// cloud is the root in the cloud key service that the wanted files ask for, in place of plan; made then says that its
	// birth is in the history. It is nil for a root on cards.
	cloud *files.CloudBirthPlan
	// add is the new root key that is made next, or nil.
	add *dueCompanyAdd
	// retire is the root key that ends next, or nil.
	retire *dueCompanyRetire
}

// companyPast is what the closed births of a company left in its bundle.
type companyPast struct {
	labels, sets []string
	// halfBorn are the keys that closed births may have left on the cards.
	halfBorn []personalstate.HalfBornSlot
	// made is the plan of the completed birth, or nil. madeIn is its ceremony.
	made   *files.CompanyBirthPlan
	madeIn string
	// cloud is the plan of the completed birth of a root in the cloud key service, or nil. A bundle has one of the two.
	cloud *files.CloudBirthPlan
	// cloudKeys are the keys of that root as the last completed ceremony recorded them.
	cloudKeys []files.CloudRootKey
	// closed are the ceremonies that a closing record settled, in the order of the chain.
	closed []CompanyClosed
	// used is, for each label, the place in the chain of records of the last completed ceremony that signed with its
	// key: the birth counts for both (record 0007, rule 16). A key that was revoked, or that ended, has none.
	used map[string]int
	// added are the plans of the completed ceremonies that added a root key, in the order of the chain. handled is the
	// last ceremony that made root keys: what a closed one before it left on a card, its plan dealt with.
	added   []*files.CompanyAddPlan
	handled string
	// revoked are the keys that a later record revoked, in the order of the chain.
	revoked []CompanyRevokedKey
	// retired are the keys that a later ceremony ended in good order, in the order of the chain.
	retired []CompanyRetiredKey
	// signed are the intermediates that a completed ceremony signed, in the order of the chain.
	signed []pastIntermediate
}

// keys are the keys of the birth, on cards or in the cloud key service, and those that were added later, with the ones
// that were revoked or that ended.
func (p companyPast) keys() []files.CompanyKeyPlan {
	made := p.root()
	if made == nil {
		return nil
	}
	out := slices.Clone(made.Keys)
	for _, a := range p.added {
		out = append(out, a.Key)
	}
	return out
}

// adoptsCards reports whether the history may hold the adoption of a root card at this place: before the birth, whose plan says
// what kind of root it makes, and after it for a certificate root, which prepares the card of a new root key too (record
// 0019, rule 3).
func (p companyPast) adoptsCards() bool { return p.made == nil || p.made.CertificateOnly }

// isActive reports whether the label is that of a key that signs for the company.
func (p companyPast) isActive(label string) bool {
	return slices.ContainsFunc(p.active(), func(k files.CompanyKeyPlan) bool { return k.Label == label })
}

// overlap is the plan of the added key whose overlap is running: it and the key that it is to replace are both active
// (record 0007, rule 3). It is nil without one.
func (p companyPast) overlap() *files.CompanyAddPlan {
	i := slices.IndexFunc(p.added, func(a *files.CompanyAddPlan) bool { return p.isActive(a.Replaces) && p.isActive(a.Key.Label) })
	if i < 0 {
		return nil
	}
	return p.added[i]
}

// BearsCompanyBirth reports whether the plan that this Found makes is the birth of a company's root.
func (f *Found) BearsCompanyBirth() bool {
	return f != nil && f.company != nil && f.company.cloud == nil && !f.company.made && len(f.Applies) > 0
}

// CompanyRootMade reports that the history holds the completed birth of the company's root that the wanted files ask for.
func (f *Found) CompanyRootMade() bool { return f != nil && f.company != nil && f.company.made }

// sameCompany reports whether the wanted files still ask for the root that the history made: the same name, release address, test mark, keys,
// cards, recovery keys and, for a pair in software that was taken over, its label. A certificate root stays one, and a root with a GPG release
// key keeps it. The entry and the card file of a key that was revoked, or that ended, may be gone. added are the entries of root_keys whose keys the
// history never made.
func sameCompany(fsys fsx.FS, past companyPast, s *wanted.Settings, test bool, cardFiles []*wanted.Card) (added []wanted.CompanyKey, same bool) {
	made := past.made
	if made.CertificateOnly != s.CertificateOnly() || made.TakesSoftwarePair() != (s.SoftwarePair() != "") {
		return nil, false
	}
	if label := s.SoftwarePair(); label != "" {
		data, err := fsx.ReadFile(fsys, made.SoftwarePairPath())
		if err != nil {
			return nil, false
		}
		if pair, err := recoverypair.ParsePair(data); err != nil || pair.Label() != label {
			return nil, false
		}
	}
	if made.Name != s.Name || made.ReleaseAddress != s.ReleaseAddress || made.Test != test {
		return nil, false
	}
	added = s.RootKeys()
	for _, k := range past.keys() {
		i := slices.IndexFunc(added, func(w wanted.CompanyKey) bool { return w.Label == k.Label && w.Card == k.Card })
		if i >= 0 {
			added = slices.Delete(added, i, i+1)
		}
		if !past.isActive(k.Label) {
			continue // neither its entry nor its card file is held to anything: the key signs no more
		}
		if i < 0 || (k.Slots.BackupRecovery != "") != s.BackupRecovery() ||
			!slices.ContainsFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == k.Card && c.SerialKey() == k.Serial }) {
			return nil, false
		}
	}
	return added, true
}

// CardSecretsAsks are the requests for card secrets that the birth of a company's root, or the adding of a root key, waits for. There is no plan while
// there is one.
func (f *Found) CardSecretsAsks() []CardSecretsAsk {
	if f == nil || f.company == nil {
		return nil
	}
	return slices.Clone(f.company.asks)
}

// findCompanyBirth is Find for a company with root_keys, after no attempt is open. It takes the first birth only: the history holds nothing but
// closed births, and every file that it needs is judged before a request is given out. After the completed birth the kinds of [companyCeremonies] say
// what is next.
func findCompanyBirth(in FindInput, s *wanted.Settings, rf rootFiles, cardFiles []*wanted.Card, st *history.State) (*Found, error) {
	if label, ok := s.CloudRoot(); ok {
		return findCloudRoot(in, s, rf, cardFiles, st, label)
	}
	fsys := in.FS
	past, pastErr := readCompanyPast(fsys, st)
	if pastErr == nil {
		// before the wanted files are judged as those of a root on cards: a root in the cloud key service has one key and
		// gets no other one, on a card or anywhere else
		if err := refuseOtherStore(past, false); err != nil {
			return nil, err
		}
	}
	check := wanted.CheckCompanyBirth
	if past.made != nil {
		check = wanted.CheckCompanyKeys
	}
	if err := check(s, rf.roots, cardFiles); err != nil {
		return nil, companyFileRefused(err)
	}
	if !slices.Contains(s.Policy.Stores, files.StorePIV) {
		return nil, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: "root_keys makes keys on PIV cards, and policy.stores does not hold piv: add piv"})
	}
	if pastErr != nil {
		return nil, pastErr
	}
	if past.made != nil {
		return findCompanyNext(companyWanted{in: in, s: s, rf: rf, cards: cardFiles, st: st, past: past})
	}
	if in.With != "" || in.Reason != "" {
		return nil, &UsageError{Msg: noCompanyRenewalWith}
	}
	if len(in.WithoutRequest) != 0 {
		return nil, &UsageError{Msg: noCompanyRenewalWithout}
	}
	keys := s.RootKeys()
	slices.SortFunc(keys, func(a, b wanted.CompanyKey) int { return strings.Compare(a.Label, b.Label) })
	cards := make([]*wanted.Card, len(keys))
	rows := make([]int, len(keys))
	labels := make([]string, len(keys))
	var err error
	for i, k := range keys {
		j := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == k.Card })
		if j < 0 {
			return nil, fmt.Errorf("the card file of %s was not read, so the birth is not planned; nothing was written", jsonset.EscapeExact(k.Card))
		}
		cards[i], labels[i] = cardFiles[j], k.Label
		if rows[i], err = companyRow(cards[i], s.CertificateOnly()); err != nil {
			return nil, companyFileRefused(err)
		}
	}
	if rows[0] != rows[1] {
		return nil, companyFileRefused(&wanted.Error{Path: cards[0].File.Path, Msg: fmt.Sprintf(
			"the first free row of this card is %d and that of %s is %d, and both keys are born in one row: correct other_rows of one of the two files",
			rows[0], jsonset.EscapeExact(cards[1].File.Path), rows[1])})
	}
	if err := checkCompanyFolders(fsys, past, labels); err != nil {
		return nil, err
	}
	// the cards that this bundle adopts itself: every one of a certificate root whose file declares no other bundle
	var sealed map[string]personalstate.RootCardSealed
	if s.CertificateOnly() {
		if sealed, err = personalstate.ReadRootCards(fsys, st); err != nil {
			return nil, factsError(err)
		}
		if err := checkKeptCards(cards, sealed); err != nil {
			return nil, companyFileRefused(err)
		}
		if ownCards(cards) {
			found := &Found{Settings: s, State: st, Root: rf.roots[0]}
			if err := planOwnRootCard(found, cards, sealed); err != nil {
				return nil, err
			}
			if found.rootCard != nil {
				return found, nil
			}
		}
	}
	sequence, err := nextCompanySequence(fsys, past)
	if err != nil {
		return nil, err
	}
	if sequence > 1 && st.End == "" {
		return nil, refused(ReasonSetStands, "%s/ holds a folder with a number and the history holds no record: move that empty folder out of the bundle", trustDir)
	}

	due := &dueCompany{sequence: sequence, plan: files.CompanyBirthPlan{CertificateOnly: s.CertificateOnly(), Name: s.Name,
		ReleaseAddress: s.ReleaseAddress, Test: rf.roots[0].Test}}
	due.plan.Reasons = slices.Clone(due.plan.RevocationReasons())
	names := make([][2]string, len(labels))
	for i, l := range labels {
		if names[i][0], names[i][1], err = companyTexts(due.plan.CertificateOnly, s.Name, s.ReleaseAddress, l, due.plan.Test); err != nil {
			return nil, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: err.Error()})
		}
	}
	found := &Found{Settings: s, State: st, company: due}
	for i, c := range cards {
		var request, answer, file *files.FileRef
		if s.CertificateOnly() && len(c.OtherRows) == 0 {
			file = &sealed[c.SerialKey()].Current.File
		} else {
			ask, data, err := askCardSecrets(fsys, c)
			if err != nil {
				return nil, err
			}
			if data == nil || !ask.Stands {
				due.asks = append(due.asks, ask)
				continue
			}
			request = &files.FileRef{Path: ask.Path, SHA256: files.Digest(ask.Data)}
			answer = &files.FileRef{Path: ask.AnswerPath, SHA256: files.Digest(data)}
		}
		slots := files.SlotsOfCompanyKey(int64(rows[i]), due.plan.CertificateOnly, s.BackupRecovery())
		k := files.CompanyKeyPlan{Label: labels[i], Card: c.Name, Serial: c.SerialKey(), Row: int64(rows[i]),
			Slots: slots, Needs: files.NeedsOfCompanyKey(s.Policy.MinFirmware),
			CertificateName: names[i][0], UserID: names[i][1], Rules: files.RulesOfCompanySlots(int64(rows[i]), slots),
			CardSteps: files.StepsOfCompanySlots(0, slots),
			Request:   request, Answer: answer, Sealed: file}
		if file != nil {
			k.Needs = k.WantedNeeds()
		}
		due.plan.Keys = append(due.plan.Keys, k)
	}
	if len(due.asks) > 0 {
		return found, nil
	}
	if err := planCompanyHalfBorn(&due.plan, past.halfBorn); err != nil {
		return nil, err
	}

	requests, err := requestNames(fsys)
	if err != nil {
		return nil, err
	}
	for _, name := range requests {
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: "requests/" + name, Reason: leftOutReason})
	}
	found.Wanted = []wanted.File{s.File}
	for _, c := range cards {
		found.Wanted = append(found.Wanted, c.File)
	}
	for _, r := range rf.roots {
		found.Wanted = append(found.Wanted, r.File)
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	for _, l := range labels {
		found.Applies = append(found.Applies, Change{Change: files.ChangeMakeCompanyKey, Object: l})
	}
	return found, nil
}

func companyFileRefused(err error) error {
	return fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
}

// companyRow is the row of the company's keys on a card: the first one that other_rows does not declare. A card of a
// certificate root may declare none: this bundle then adopts it itself and takes the row of an adoption.
func companyRow(c *wanted.Card, certificateOnly bool) (int, error) {
	bad := func(format string, args ...any) (int, error) {
		return 0, &wanted.Error{Path: c.File.Path, Msg: fmt.Sprintf(format, args...)}
	}
	if len(c.Name) > maxCompanyCardName {
		return bad("the name of a card of a company is at most %d characters, because it is part of the name of the request folder: give the file a shorter name", maxCompanyCardName)
	}
	if len(c.OtherRows) == 0 {
		if certificateOnly {
			return wanted.FirstBundleRow, nil
		}
		return bad("write other_rows: a company shares each root card with the bundle that adopted it, and other_rows names the rows of that bundle")
	}
	row, ok := c.FirstFreeRow()
	switch {
	case !ok:
		return bad("other_rows declares every row, so no row is left for the keys of this bundle")
	case row < companyFirstKeyRow:
		return bad("other_rows leaves row %d free, and an adoption takes that row: write %d in other_rows", row, row)
	}
	return row, nil
}

// ownCards reports whether this bundle adopts a card of the birth itself: its file declares no row of another bundle.
func ownCards(cards []*wanted.Card) bool {
	return slices.ContainsFunc(cards, func(c *wanted.Card) bool { return len(c.OtherRows) == 0 })
}

// checkKeptCards refuses a card that this bundle adopted and whose file now says that another bundle keeps rows on it
// before row 3: the secrets are here, and nobody is asked for them.
func checkKeptCards(cards []*wanted.Card, sealed map[string]personalstate.RootCardSealed) error {
	for _, c := range cards {
		if sealed[c.SerialKey()].Current != nil && len(c.OtherRows) > 0 {
			return &wanted.Error{Path: c.File.Path, Msg: "this bundle adopted this card and keeps its secrets, so its keys take row 2: take out other_rows"}
		}
	}
	return nil
}

// planOwnRootCard turns found into the adoption of the first card by name, of those without other_rows, that this bundle has
// not adopted or whose adoption stopped (record 0019, rule 3). It leaves found without one when each has its secrets here.
func planOwnRootCard(found *Found, cards []*wanted.Card, sealed map[string]personalstate.RootCardSealed) error {
	var own []*wanted.Card
	var named []string
	for _, c := range cards {
		if len(c.OtherRows) == 0 {
			own, named = append(own, c), append(named, c.Name)
		}
	}
	return planRootCardOf(found, own, named, sealed)
}

// readCompanyPast holds the history to that of a company's root: each ceremony, completed or closed, is of a kind of [companyCeremonies] and fits in
// its place: closed births, then the completed birth, then what the root signs.
func readCompanyPast(fsys fsx.FS, st *history.State) (companyPast, error) {
	past := companyPast{used: map[string]int{}}
	if st == nil {
		return past, errors.New("the history gave no state, and nothing was written")
	}
	notFirst := func(what string) error {
		return fmt.Errorf("%w: the bundle has %s; only the first birth of a company's root is built, and nothing was written", ErrNotFirst, what)
	}
	read := func(name, digest string) ([]byte, error) {
		b, err := fsx.ReadFile(fsys, name)
		if err == nil && files.Digest(b) != digest {
			err = errors.New("the file is not the one that the history names")
		}
		if err != nil {
			return nil, fmt.Errorf("%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(name), err)
		}
		return b, nil
	}
	for i, c := range st.Chain {
		if c.Command == files.CommandApply && c.Outcome == files.OutcomeCompleted {
			rec, plan := completedCompanyApply(read, c)
			if plan != nil && plan.CardAdoption != nil && past.adoptsCards() {
				continue // the adoption of a card of this certificate root
			}
			if k := companyCeremonyOfPlan(plan); k != nil && k.completed(&past, companyCompleted{folder: c.Folder, at: i, rec: rec, plan: plan}) {
				past.sets = append(past.sets, recordSets(rec)...)
				continue
			}
		}
		if c.Command != files.CommandClose && c.Command != files.CommandRevoke {
			return past, notFirst("a ceremony record that does not close a stopped birth")
		}
		b, err := read("history/"+c.Folder+"/"+files.RecordFile, c.SHA256)
		if err != nil {
			return past, err
		}
		if c.Command == files.CommandRevoke {
			rec, err := files.ReadRecord(b)
			if err != nil || !past.takeRevoke(c.Folder, i, rec) {
				return past, notFirst("a record of revoke that is not of a root key of this company")
			}
			past.sets = append(past.sets, recordSets(rec)...)
			continue
		}
		rec, err := files.ReadRecord(b)
		if err != nil || rec.Closes == nil {
			return past, fmt.Errorf("a closing record of the history cannot be read, and nothing was written: %w", err)
		}
		closed := CompanyClosed{Ceremony: rec.Closes.Ceremony, Reason: rec.Closes.Reason}
		if sets := recordSets(rec); len(sets) > 0 {
			closed.Set = sets[0]
		}
		past.closed = append(past.closed, closed)
		dir := "history/" + rec.Closes.Ceremony + "/"
		if b, err = read(dir+files.AttemptFile, rec.Closes.AttemptSHA256); err != nil {
			return past, err
		}
		attempt, err := files.ReadAttempt(b)
		if err != nil {
			return past, fmt.Errorf("an attempt of the history cannot be read, and nothing was written: %w", err)
		}
		other := notFirst("a closed attempt that was not a company's birth")
		if attempt.Root != "" && past.made == nil && past.cloud == nil {
			return past, other
		}
		if b, err = read(dir+files.PlanFile, attempt.PlanSHA256); err != nil {
			return past, err
		}
		plan, err := files.ReadPlan(b)
		if err != nil {
			return past, fmt.Errorf("a plan of the history cannot be read, and nothing was written: %w", err)
		}
		if plan.CardAdoption != nil && attempt.Root == "" && past.adoptsCards() {
			continue // a stopped adoption of a card: ReadRootCards knows its sealed file
		}
		k := companyCeremonyOfPlan(plan)
		if k == nil || k.signs != (attempt.Root != "") {
			return past, other
		}
		if k.closed != nil {
			if err := k.closed(fsys, &past, rec, plan); err != nil {
				return past, err
			}
		}
		// the set of a stopped ceremony, when one stands, is not trust
		past.sets = append(past.sets, recordSets(rec)...)
	}
	// A trust set that no record lists is one that nothing explains.
	for _, l := range st.Lists {
		if !slices.Contains(past.sets, l.Name) {
			return past, notFirst("a trust set")
		}
	}
	return past, nil
}

// recordSets are the folders of trust sets whose files a record lists.
func recordSets(rec *files.Record) []string {
	var sets []string
	for _, a := range rec.Artifacts {
		if rest, ok := strings.CutPrefix(a.Path, trustDir+"/"); ok {
			set, _, _ := strings.Cut(rest, "/")
			sets = append(sets, set)
		}
	}
	return sets
}

// completedCompanyApply reads the record and the plan of a completed apply. The plan is nil when one of the two cannot be read.
func completedCompanyApply(read func(name, digest string) ([]byte, error), c history.CeremonyInfo) (*files.Record, *files.Plan) {
	b, err := read("history/"+c.Folder+"/"+files.RecordFile, c.SHA256)
	if err != nil {
		return nil, nil
	}
	rec, err := files.ReadRecord(b)
	if err != nil {
		return nil, nil
	}
	if b, err = read("history/"+c.Folder+"/"+files.PlanFile, rec.PlanSHA256); err != nil {
		return nil, nil
	}
	plan, err := files.ReadPlan(b)
	if err != nil {
		return nil, nil
	}
	return rec, plan
}

// companyLeftBy adds to the list the keys that one closed ceremony may have left on the cards: rec is its closing record and keys are those that its
// plan makes.
func companyLeftBy(fsys fsx.FS, rec *files.Record, keys []files.CompanyKeyPlan, list []personalstate.HalfBornSlot) ([]personalstate.HalfBornSlot, error) {
	left, err := personalstate.CompanyHalfBorn(fsys, rec, keys, list)
	if err != nil {
		return nil, factsError(err)
	}
	return left, nil
}

// checkCompanyFolders refuses a birth whose folders hold a file that it may not stand beside: roots/<label>/ of a new key, a folder under roots/
// that no closed birth explains, and a trust set that no closed birth lists. A birth replaces nothing.
func checkCompanyFolders(fsys fsx.FS, past companyPast, labels []string) error {
	list := func(dir string) ([]string, error) {
		ents, err := fsx.ReadDir(fsys, dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", dir, err)
		}
		var held []string
		for _, e := range ents {
			if fsx.HasTempPrefix(e.Name()) {
				continue
			}
			has := true
			if e.IsDir() {
				if has, err = holdsFile(dir+"/"+e.Name(), fsys); err != nil {
					return nil, err
				}
			}
			if has {
				held = append(held, e.Name())
			}
		}
		return held, nil
	}
	roots, err := list(rootsDir)
	if err != nil {
		return err
	}
	for _, name := range roots {
		closed := slices.Contains(past.labels, name)
		switch {
		case slices.Contains(labels, name) && closed:
			other := "give both keys new labels"
			if len(labels) == 1 {
				other = "give the key a new label"
			}
			return refused(ReasonBirthStopped, "roots/ holds files of a stopped birth under the label %s, and nothing there is ever replaced: "+
				"%s in root_keys of ritueel.yaml, then run apply again", name, other)
		case slices.Contains(labels, name):
			return refused(ReasonSetStands, "roots/ holds files under the label %s, and a birth replaces nothing: look at them with ritueel check history", name)
		case !closed:
			return fmt.Errorf("%w: the bundle has an entry under roots/ that no stopped birth explains, %s; nothing was written", ErrNotFirst, jsonset.EscapeExact(name))
		}
	}
	sets, err := list(trustDir)
	if err != nil {
		return err
	}
	for _, name := range sets {
		if !slices.Contains(past.sets, name) {
			return fmt.Errorf("%w: the bundle has a trust set that no stopped birth explains, %s; nothing was written", ErrNotFirst, jsonset.EscapeExact(trustDir+"/"+name))
		}
	}
	return nil
}

// nextCompanySequence is the number of the trust set of the birth: the next after every number under trust/, also of closed ceremonies.
func nextCompanySequence(fsys fsx.FS, past companyPast) (int64, error) {
	ents, err := fsx.ReadDir(fsys, trustDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", trustDir, err)
	}
	names := slices.Clone(past.sets)
	for _, e := range ents {
		names = append(names, e.Name())
	}
	var highest int64
	for _, name := range names {
		if n, ok := personalset.SetNumber(name); ok {
			highest = max(highest, n)
		}
	}
	return highest + 1, nil
}

// askCardSecrets is the request for the secrets of a card and the bytes of its answer, nil while there is none. A request with other bytes, a folder
// that holds anything else and a delegation of the same name are refused.
func askCardSecrets(fsys fsx.FS, c *wanted.Card) (CardSecretsAsk, []byte, error) {
	none := CardSecretsAsk{}
	name := companyRequestName + c.Name
	request, answer, err := files.CardSecretsRequestPaths(name)
	if err != nil {
		return none, nil, companyFileRefused(&wanted.Error{Path: c.File.Path, Msg: "the name of the card file cannot be part of the name of a request folder: use small letters, digits and hyphens"})
	}
	data, err := files.CardSecretsRequest{Name: name, Card: c.Name, Serial: c.SerialKey(), Generation: int64(c.AdminPINGeneration)}.Marshal()
	if err != nil {
		return none, nil, fmt.Errorf("the request for the secrets of the card %s cannot be made, and nothing was written: %w", jsonset.EscapeExact(c.Name), err)
	}
	ask := CardSecretsAsk{Card: c.Name, Path: request, AnswerPath: answer, Data: data}
	dir := path.Dir(request)
	delegation := wanted.DelegationsDir + "/" + name + ".yaml"
	if _, err := fsx.ReadFile(fsys, delegation); !errors.Is(err, fs.ErrNotExist) {
		return none, nil, refused(ReasonRequestRefused, "a delegation has the name of the request folder %s: give the delegation another name", dir)
	}
	ents, err := fsx.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return ask, nil, nil
	}
	if err != nil {
		return none, nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", dir, err)
	}
	var sealed []byte
	answered := false
	for _, e := range ents {
		at := dir + "/" + e.Name()
		switch {
		case fsx.HasTempPrefix(e.Name()):
		case at == request:
			held, err := fsx.ReadFileMax(fsys, at, files.MaxCardSecretsRequestSize)
			if err != nil && !errors.Is(err, fsx.ErrTooLarge) {
				return none, nil, fmt.Errorf("%s cannot be read, and nothing was written: %w", at, err)
			}
			if err != nil || !bytes.Equal(held, data) {
				return none, nil, refused(ReasonRequestRefused, "%s is not the request that the card file asks for now: move the folder %s out of the bundle and keep it, then run apply again", at, dir)
			}
			ask.Stands = true
		case at == answer:
			if sealed, err = fsx.ReadFileMax(fsys, at, maxSealedAnswer); err != nil {
				return none, nil, fmt.Errorf("%s cannot be read, and nothing was written: %w", at, err)
			}
			answered = true
		default:
			return none, nil, refused(ReasonRequestRefused, "the folder %s holds %s, which is neither the request for card secrets nor its answer", dir, jsonset.EscapeExact(e.Name()))
		}
	}
	switch {
	case answered && !ask.Stands:
		return none, nil, refused(ReasonRequestRefused, "%s is an answer that has no request: move it out of the bundle and keep it, then run apply again", answer)
	case answered && len(sealed) == 0:
		return none, nil, refused(ReasonRequestRefused, "%s is empty, so it is no answer: move it out of the bundle and keep it, then copy the answer here again", answer)
	}
	return ask, sealed, nil
}

// planCompanyHalfBorn adds to each key of the plan the delete of the keys that closed births may have left in the slots of its row. A key on a card
// that the plan does not use is listed as left behind. Another slot of a card that the plan uses is a refusal: no step of the plan could empty it.
// Only where nothing shows that a key was ever in such a slot, it is listed as left behind too.
func planCompanyHalfBorn(b *files.CompanyBirthPlan, left []personalstate.HalfBornSlot) error {
	for _, h := range left {
		i := slices.IndexFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.Serial == h.Serial })
		var slots []string
		if i >= 0 {
			slots = files.RootCardSlots(b.Keys[i].Row)
		}
		if i < 0 || h.NoEvidence && !slices.Contains(slots, h.Slot) {
			b.LeftBehind = append(b.LeftBehind, files.LeftBehindKey{Ceremony: h.Ceremony, Label: h.Label, Card: h.Card,
				Serial: h.Serial, Slot: h.Slot, PublicKeySHA256: h.PublicKeySHA256})
			continue
		}
		k := &b.Keys[i]
		if k.HalfBorn == nil {
			k.HalfBorn = &files.CompanyHalfBorn{}
		}
		key := &files.HalfBornKey{Ceremony: h.Ceremony, Label: h.Label, PublicKeySHA256: h.PublicKeySHA256}
		switch h.Slot {
		case slots[0]:
			k.HalfBorn.X509Root = key
		case slots[1]:
			k.HalfBorn.OpenPGPPrimary = key
		case slots[3]:
			k.HalfBorn.BackupRecovery = key
		default:
			return refused(ReasonBirthStopped, "the closed birth history/%s may have left a key on the card %s, serial %s, slot %s, and this birth makes no key there: "+
				"correct other_rows of the card file, so that this birth takes the row of that one and deletes that key first: "+
				"add a row that is missing in other_rows, or take out a row that was added to it. "+
				"Do not take back a row that another bundle uses now: that bundle's key is in it",
				jsonset.EscapeExact(h.Ceremony), jsonset.EscapeExact(h.Card), jsonset.EscapeExact(h.Serial), jsonset.EscapeExact(h.Slot))
		}
		k.CardSteps = files.StepsOfCompanySlots(companyDeletes(k.HalfBorn), k.Slots)
	}
	return nil
}

func companyDeletes(h *files.CompanyHalfBorn) int {
	n := 0
	if h != nil {
		for _, k := range []*files.HalfBornKey{h.X509Root, h.OpenPGPPrimary, h.BackupRecovery} {
			if k != nil {
				n++
			}
		}
	}
	return n
}

// WriteCardSecretsRequests writes each request that does not stand yet, whole or not at all.
func WriteCardSecretsRequests(w *fsx.Writer, asks []CardSecretsAsk) error {
	for _, a := range asks {
		if a.Stands {
			continue
		}
		dir := path.Dir(a.Path)
		for _, d := range []string{path.Dir(dir), dir} {
			_, err := fsx.ReadDir(w.FS, d)
			if errors.Is(err, fs.ErrNotExist) {
				err = w.Mkdir(d, 0o700)
			}
			if err != nil {
				return fmt.Errorf("the folder %s of a request for card secrets was not made: %w", d, err)
			}
		}
		if err := w.WriteFile(a.Path, a.Data, 0o644); err != nil {
			return fmt.Errorf("the request %s was not written: %w", a.Path, err)
		}
	}
	return nil
}

// CardSecretsWords says which requests the birth, or the adding of a root key, waits for and what to do next, one string a line. written is true when this
// run wrote those that did not stand.
func CardSecretsWords(asks []CardSecretsAsk, written bool) []string {
	lines := []string{"no plan yet: the birth of the company's root needs the secrets of its root cards from the bundle that adopted them"}
	if len(asks) == 1 && asks[0].NewKey != "" {
		lines[0] = fmt.Sprintf("no plan yet: the new root key %s needs the secrets of its root card from the bundle that adopted that card; "+
			"the root keys of the company stay as they are", jsonset.EscapeExact(asks[0].NewKey))
	}
	for _, a := range asks {
		state := "would be written"
		switch {
		case a.Stands:
			state = "stands already"
		case written:
			state = "written"
		}
		lines = append(lines, fmt.Sprintf("request for the card %s: %s, %s", jsonset.EscapeExact(a.Card), a.Path, state),
			fmt.Sprintf("  its SHA-256 digest is %s: compare it with the person who answers it", files.Digest(a.Data)))
	}
	for _, a := range asks {
		lines = append(lines,
			fmt.Sprintf("for the card %s: copy the folder %s into the requests/ folder of the bundle that adopted the card", jsonset.EscapeExact(a.Card), path.Dir(a.Path)),
			"  run ritueel apply there, then copy the folder back here: it then holds "+a.AnswerPath)
	}
	return append(lines, "then run ritueel apply here again")
}
