package cardfacts

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// ceremonyRecord is a record of the chain with its plan. plan is nil for the command revoke, which has none.
type ceremonyRecord struct {
	folder string
	rec    *files.Record
	plan   *files.Plan
}

func (c ceremonyRecord) completed() bool { return c.rec.Outcome == files.OutcomeCompleted }

// ran is the folder of the ceremony that the record is about: its own, or the closed one.
func (c ceremonyRecord) ran() string {
	if c.rec.Closes != nil {
		return c.rec.Closes.Ceremony
	}
	return c.folder
}

// bundle is one folder that is being read.
type bundle struct {
	ctx  context.Context
	fsys fsx.FS
	out  cardview.Folder
	// why are the reasons why the folder is not readable.
	why   []string
	stops []cardview.Stop
	// opened is true when every open ceremony of the folder is in stops.
	opened bool
	// cardsUnread is true when a card file could not be read. Nobody then knows which card it is of: any card can be it.
	cardsUnread bool
	// names are the names that the list gives the cards, by serial number.
	names map[string]string

	// walked is the check of the history, and state its state, nil when the history is not clean.
	walked  *history.Inspection
	state   *history.State
	records []ceremonyRecord
	// openBirths are the keys that the open ceremonies made.
	openBirths []*files.BirthLine
	// done are the files that a completed record lists.
	done map[string]bool
	// closed are the files that the record of a closed ceremony lists: what the ceremony that stopped left.
	closed map[string]bool
	// rootFiles are the files below roots/.
	rootFiles []string
	// publics are the public keys of the files of the folder, each with the files that hold it.
	publics []*found
	roots   []*files.RootJSON
	// recordTest and wantedTest are the two marks of a test bundle.
	recordTest, wantedTest bool
	// bound are the requests of the completed records by the key.
	bound map[string][]boundKey
	// told are the digests and the fingerprints of the keys that were given.
	told map[string]bool
}

type found struct {
	public
	paths []string
}

// readBundle reads one folder. It never fails: a folder that cannot be read is given as one that is not readable, with
// what could be read.
func readBundle(ctx context.Context, owner, dir string, names map[string]string) *bundle {
	b := &bundle{ctx: ctx, out: cardview.Folder{Owner: owner, Readable: true}, names: names,
		done: map[string]bool{}, closed: map[string]bool{}, told: map[string]bool{}, bound: map[string][]boundKey{}}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		b.fault("the folder cannot be opened: %v", err)
		return b
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	b.fsys = fsys
	if _, err := wanted.LoadSettings(fsys); err != nil {
		// an empty folder is the place of a disk that is not there, and a later version writes another file
		b.fault("its %s cannot be read: %v", wanted.SettingsPath, err)
	}
	b.cards()
	b.history()
	b.scan()
	b.keys()
	return b
}

// fault makes the folder one that is not readable.
func (b *bundle) fault(format string, args ...any) {
	b.out.Readable = false
	b.why = append(b.why, fmt.Sprintf(format, args...))
}

// cards gives every card file. Whether a card still opens old mail is not known before the keys are read.
func (b *bundle) cards() {
	names, err := wanted.ListCardNames(b.fsys)
	if err != nil {
		b.cardsUnread = true
		b.fault("the card files cannot be listed: %v", err)
		return
	}
	for _, name := range names {
		c, err := wanted.LoadCard(b.fsys, name)
		if err != nil {
			b.cardsUnread = true
			b.fault("the card file %s cannot be read: %v", name, err)
			continue
		}
		b.out.Cards = append(b.out.Cards, cardview.CardRecord{Serial: c.SerialKey(), Name: c.Name, Kind: c.Kind})
	}
}

// home is a card with the name that it has today, never one of an old record: a name can have moved to another card.
func (b *bundle) home(serial string) cardview.Home {
	key := wanted.SerialKey(serial)
	h := cardview.Home{Serial: key, Name: b.names[key]}
	for _, c := range b.out.Cards {
		if h.Name == "" && c.Serial == key {
			h.Name = c.Name
		}
	}
	return h
}

// history judges the history and reads its records, and the ceremonies that are open.
func (b *bundle) history() {
	in, err := history.Inspect(b.ctx, b.fsys)
	if err != nil {
		b.fault("the history cannot be read: %v", err)
		return
	}
	b.opened = true
	for _, folder := range in.Unfinished {
		b.open(folder)
	}
	if in.State == nil {
		why := in.OrderErr
		if why == nil {
			why = errors.New("the check of the history found a fault")
			if f := in.Report.Failing(); len(f) > 0 {
				why = fmt.Errorf("the check of the history found: %s %s: %s", f[0].Code, jsonset.EscapeExact(f[0].Path), f[0].Detail)
			}
		}
		b.fault("%v", why)
		return
	}
	b.walked, b.state = in, in.State
	for _, c := range in.State.Chain {
		r, err := b.record(c)
		if err != nil {
			b.fault("the record of history/%s cannot be read: %v", jsonset.EscapeExact(c.Folder), err)
			continue
		}
		b.records = append(b.records, r)
		if !r.completed() {
			for _, a := range r.rec.Artifacts {
				b.closed[a.Path] = true
			}
			continue
		}
		for _, a := range r.rec.Artifacts {
			b.done[a.Path] = true
		}
		for _, word := range words(r.rec.Applied) {
			if changes[word] == "" {
				b.fault("the record of history/%s holds the change %+q, which this version of ritueel does not know", jsonset.EscapeExact(c.Folder), word)
			}
		}
	}
}

// words are the changes of a record, "" for an entry of another form.
func words(applied []any) []string {
	var out []string
	for _, e := range applied {
		m, _ := e.(map[string]any)
		word, _ := m["change"].(string)
		out = append(out, word)
	}
	return out
}

func (b *bundle) record(c history.CeremonyInfo) (ceremonyRecord, error) {
	out := ceremonyRecord{folder: c.Folder}
	data, err := b.digested("history/"+c.Folder+"/"+files.RecordFile, c.SHA256)
	if err != nil {
		return out, err
	}
	if out.rec, err = files.ReadRecord(data); err != nil {
		return out, err
	}
	sum := out.rec.PlanSHA256
	switch {
	case out.rec.Closes != nil:
		data, err := b.digested("history/"+out.ran()+"/"+files.AttemptFile, out.rec.Closes.AttemptSHA256)
		if err != nil {
			return out, err
		}
		attempt, err := files.ReadAttempt(data)
		if err != nil {
			return out, err
		}
		sum = attempt.PlanSHA256
	case out.rec.Command == files.CommandRevoke:
		return out, nil
	}
	out.plan, err = b.planOf(out.ran(), sum)
	return out, err
}

func (b *bundle) planOf(folder, sum string) (*files.Plan, error) {
	data, err := b.digested("history/"+folder+"/"+files.PlanFile, sum)
	if err != nil {
		return nil, err
	}
	return files.ReadPlan(data)
}

// digested reads a file that a record names with its digest.
func (b *bundle) digested(name, sum string) ([]byte, error) {
	data, err := fsx.ReadFile(b.fsys, name)
	if err == nil && files.Digest(data) != sum {
		err = fmt.Errorf("%s is not the file that the record names", jsonset.EscapeExact(name))
	}
	return data, err
}

// cardCopy is the serial number in the copy of a card file that a ceremony kept.
func (b *bundle) cardCopy(folder string, list []files.FileRef, name string) (serial string, err error) {
	p := wanted.CardsDir + "/" + name + ".yaml"
	i := slices.IndexFunc(list, func(f files.FileRef) bool { return f.Path == p })
	if i < 0 {
		return "", fs.ErrNotExist
	}
	data, err := b.digested("history/"+folder+"/"+files.WantedDir+"/"+p, list[i].SHA256)
	if err != nil {
		return "", err
	}
	c, err := wanted.ParseCard(name, data)
	if err != nil {
		return "", err
	}
	return c.SerialKey(), nil
}

// scan collects the public keys of every file of roots/, trust/ and requests/.
func (b *bundle) scan() {
	for _, top := range []string{"roots", "trust", "requests"} {
		b.scanFolder(top, 0)
	}
}

// maxDepth is how deep the files lie below roots/, trust/ and requests/.
const maxDepth = 3

func (b *bundle) scanFolder(dir string, depth int) {
	entries, err := fsx.ReadDir(b.fsys, dir)
	if depth == 0 && errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil || depth > maxDepth {
		b.fault("the folder %s cannot be read: %v", jsonset.EscapeExact(dir), err)
		return
	}
	for _, e := range entries {
		name := dir + "/" + e.Name()
		switch {
		case fsx.HasTempPrefix(e.Name()): // what a write that was cut left
		case e.IsDir():
			b.scanFolder(name, depth+1)
		default:
			b.scanFile(name)
		}
	}
}

func (b *bundle) scanFile(name string) {
	if strings.HasPrefix(name, "roots/") {
		b.rootFiles = append(b.rootFiles, name)
	}
	request := strings.HasPrefix(name, "requests/")
	data, err := fsx.ReadFile(b.fsys, name)
	var keys []public
	if err == nil {
		keys, err = publicsIn(name, data)
	}
	switch {
	case request && errors.Is(err, errUnknownFile):
		return // a person may put a file there, and only a request and its answer hold a key
	case request && err != nil && b.answered(name):
		return // the record holds the key of the request
	case err != nil:
		b.fault("%s cannot be read: %v", jsonset.EscapeExact(name), err)
	}
	for _, k := range keys {
		i := slices.IndexFunc(b.publics, func(f *found) bool { return f.sum == k.sum && f.print == k.print })
		if i < 0 {
			i = len(b.publics)
			b.publics = append(b.publics, &found{public: k})
		}
		b.publics[i].paths = append(b.publics[i].paths, name)
	}
}

// answered reports whether a completed record names the request in the folder of the file.
func (b *bundle) answered(name string) bool {
	return slices.ContainsFunc(b.records, func(c ceremonyRecord) bool {
		return c.completed() && slices.ContainsFunc(c.rec.Requests, func(q files.RecordRequest) bool {
			return strings.HasPrefix(name, "requests/"+q.Stem+"/")
		})
	})
}

// bySum is the public key with the digest, and byPrint the one with the fingerprint.
func (b *bundle) bySum(sum string) public {
	return b.find(func(f *found) bool { return sum != "" && f.sum == sum })
}

func (b *bundle) byPrint(print string) public {
	return b.find(func(f *found) bool { return print != "" && f.print == print })
}

func (b *bundle) find(is func(*found) bool) public {
	if i := slices.IndexFunc(b.publics, is); i >= 0 {
		return b.publics[i].public
	}
	return public{}
}

// give adds the key to the folder. k.Public and the digest are filled from p.
func (b *bundle) give(k cardview.Key, p public) {
	k.Public, k.PublicSHA256 = p.der, p.sum
	if p.print != "" {
		print, err := hex.DecodeString(p.print)
		if err != nil {
			b.fault("a fingerprint cannot be read: %v", err)
		}
		k.Fingerprint = print
		b.told[p.print] = true
	}
	if p.sum != "" {
		b.told[p.sum] = true
	}
	k.RecordTest, k.WantedTest = b.recordTest, b.wantedTest
	b.out.Keys = append(b.out.Keys, k)
}

// journal reads the journal of births of a ceremony. sum is the digest that a record holds of it, "" for none.
func (b *bundle) journal(folder, sum string) ([]*files.BirthLine, error) {
	name := "history/" + folder + "/" + files.BirthsFile
	data, err := fsx.ReadFile(b.fsys, name)
	absent := errors.Is(err, fs.ErrNotExist)
	switch {
	case absent && (sum == "" || sum == files.JournalAbsent):
		return nil, nil
	case err != nil:
		return nil, err
	case sum != "" && files.Digest(data) != sum:
		return nil, fmt.Errorf("%s is not the file that the record names", jsonset.EscapeExact(path.Clean(name)))
	}
	lines, _, err := fsx.ReadJournal(b.fsys, name) // a line that was cut counts as not written
	if err != nil {
		return nil, err
	}
	var out []*files.BirthLine
	for _, raw := range lines {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			return out, err
		}
		if _, known := purposes[l.Purpose]; !known {
			return out, fmt.Errorf("it holds the purpose %+q, which this version of ritueel does not know", l.Purpose)
		}
		if stores[l.Store] == 0 {
			return out, fmt.Errorf("it holds the key store %+q, which this version of ritueel does not know", l.Store)
		}
		out = append(out, l)
	}
	return out, nil
}

// cardOfPlace is the serial number in the place of a birth on a card, "" when the line names none.
func cardOfPlace(l *files.BirthLine) string {
	if stores[l.Store] != onCard {
		return ""
	}
	serial, _, ok := strings.Cut(l.Place, "/")
	if ok && isSerial(serial) {
		return wanted.SerialKey(serial)
	}
	return ""
}
