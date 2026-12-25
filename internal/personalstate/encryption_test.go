//go:build linux || darwin

package personalstate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
)

// ekBackup is the backup number n of the tests.
type ekBackup int

func (n ekBackup) data() []byte { return []byte(fmt.Sprintf("backup %d\n", int(n))) }

func (n ekBackup) fingerprint() string { return fmt.Sprintf("%040x", int(n)) }

func (n ekBackup) ref() files.FileRef {
	d := files.Digest(n.data())
	return files.FileRef{Path: files.EncryptionKeyPath(n.fingerprint(), d), SHA256: d}
}

func (n ekBackup) key(gen int64) files.LoadKey {
	return files.LoadKey{Fingerprint: n.fingerprint(), Generation: gen, Sealed: n.ref()}
}

var ekPrimary = strings.Repeat("a", 40)

// ekBundle is a suBundle that holds trust sets, which a make writes one of.
type ekBundle struct {
	*suBundle
	sets int64
}

// ekNew is a bundle with one completed apply that wrote the first trust set.
func ekNew(t *testing.T) *ekBundle {
	t.Helper()
	b := &ekBundle{suBundle: suNew(t)}
	folder := b.folder("apply")
	change := []any{map[string]any{"change": "create", "object": "x509/A"}}
	set := b.trustSet()
	sequence := b.sets
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: b.end, TrustSequence: &sequence}
	b.finish(folder, plan, &files.Record{Applied: change, TrustSequence: sequence, Artifacts: set})
	return b
}

// trustSet writes the next trust set and returns its files.
func (b *ekBundle) trustSet() []files.FileRef {
	b.t.Helper()
	b.sets++
	dir := fmt.Sprintf("trust/%d-%08x", b.sets, 0x3fa9c1d2+b.sets)
	list := map[string]any{"version": 1, "sequence": b.sets}
	if b.end != "" {
		list["last_record_sha256"] = b.end
	}
	data, err := json.Marshal(map[string]any(list))
	if err != nil {
		b.t.Fatal(err)
	}
	var out []files.FileRef
	for name, content := range map[string][]byte{"keys.txt": []byte(dir + "\n"), "root-list.json": data} {
		b.put(dir+"/"+name, content)
		out = append(out, files.FileRef{Path: dir + "/" + name, SHA256: files.Digest(content)})
	}
	slices.SortFunc(out, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	return out
}

// finish writes the plan, the wanted copy and the completed record of the ceremony.
func (b *ekBundle) finish(folder string, plan *files.Plan, rec *files.Record) {
	b.t.Helper()
	planBytes, err := plan.Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	wanted := []byte("name: test\n")
	b.put("history/"+folder+"/plan.json", planBytes)
	b.put("history/"+folder+"/wanted/ritueel.yaml", wanted)
	rec.Version, rec.Ceremony, rec.Command, rec.Outcome = 1, folder, files.CommandApply, files.OutcomeCompleted
	rec.PlanSHA256, rec.PrevRecordSHA256 = files.Digest(planBytes), b.end
	rec.Wanted = []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest(wanted)}}
	b.record(folder, rec)
}

// ekRun is one make.
type ekRun struct {
	n        ekBackup
	gen      int64
	finishes bool
}

func ekChange(change, object string) []any {
	return []any{map[string]any{"change": change, "object": object}}
}

func (b *ekBundle) makePlan(folder string, r ekRun) *files.Plan {
	sequence := b.sets + 1
	k := &files.EncryptionKey{
		Label: "A", Fingerprint: ekPrimary, CertificateSHA256: strings.Repeat("c", 64), Generation: max(r.gen, 1),
		Algorithm: files.EncryptionAlgorithm, KDF: files.EncryptionKDF,
		Created: "2026-11-14T10:00:00Z", Ends: "2027-12-14T10:00:00Z", Writes: []string{"trust/a.asc"},
	}
	if r.finishes {
		ref := r.n.ref()
		k.Finishes = &ref
	}
	return &files.Plan{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: ekChange(files.ChangeMakeEncryptionKey, "openpgp/encryption"),
		LastRecordSHA256: b.end, Root: &files.PlanRoot{Label: "A", OpenPGP: ekPrimary}, BaseSequence: b.sets, TrustSequence: &sequence,
		Signatures: []any{map[string]any{"n": 1, "kind": "subkey-binding", "derived": true}}, EncryptionKey: k,
	}
}

// made is a completed make.
func (b *ekBundle) made(r ekRun) {
	b.t.Helper()
	folder := b.folder("apply")
	plan := b.makePlan(folder, r)
	set := b.trustSet()
	b.put(r.n.ref().Path, r.n.data())
	b.finish(folder, plan, &files.Record{
		Applied: plan.Applies, Root: plan.Root, TrustSequence: b.sets, Artifacts: append([]files.FileRef{r.n.ref()}, set...),
	})
}

// stopped is a make that stopped after it sealed its backup, and its closing record, which lists it.
func (b *ekBundle) stopped(r ekRun) {
	b.t.Helper()
	folder := b.folder("apply")
	planBytes, err := b.makePlan(folder, r).Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes), Root: "A"}).Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	b.put("history/"+folder+"/plan.json", planBytes)
	b.put("history/"+folder+"/attempt.json", attempt)
	b.put(r.n.ref().Path, r.n.data())
	closing := b.folder("close")
	b.record(closing, &files.Record{
		Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: b.end,
		Artifacts: []files.FileRef{r.n.ref()},
		Closes:    &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"},
	})
}

// ekLoad is one load: of the key on the card with the serial, set up in the generation setup.
type ekLoad struct {
	card, serial string
	setup        int64
	key          files.LoadKey
	replaces     []files.LoadKey
}

// stoppedLoad is a load that stopped after its attempt, and its closing record.
func (b *ekBundle) stoppedLoad(l ekLoad) {
	b.t.Helper()
	folder := b.folder("apply")
	if l.serial == "" {
		l.serial = "123"
	}
	plan := &files.Plan{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: ekChange(files.ChangeLoadEncryptionKey, "cards/"+l.card),
		LastRecordSHA256: b.end, CardLoad: &files.CardLoad{Card: l.card, Serial: l.serial, Generation: max(l.setup, 1), Touch: "on", Key: l.key},
	}
	planBytes, err := plan.Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}).Canonical()
	if err != nil {
		b.t.Fatal(err)
	}
	b.put("history/"+folder+"/plan.json", planBytes)
	b.put("history/"+folder+"/attempt.json", attempt)
	closing := b.folder("close")
	b.record(closing, &files.Record{
		Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: b.end,
		Artifacts: []files.FileRef{},
		Closes:    &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"},
	})
}

// The keys that a card may hold are those of every load of it, completed or stopped, across its set-ups, the newest first and each once.
func TestTheOlderKeysThatACardMayHold(t *testing.T) {
	b := ekNew(t)
	b.made(ekRun{n: 1})
	b.completed(suRun{file: suFile{"daily", 1}})
	older := func(serial string, want ...ekBackup) {
		t.Helper()
		var keys []files.LoadKey
		for _, n := range want {
			keys = append(keys, n.key(1))
		}
		if got := b.read().OlderOf(serial); !slices.Equal(got, keys) {
			t.Errorf("serial %s: %+v, want backups %v", serial, got, want)
		}
	}
	older("123")
	b.loaded(ekLoad{card: "daily", key: ekBackup(1).key(1)})
	older("123") // the current key
	b.made(ekRun{n: 2})
	older("123", 1)
	b.stoppedLoad(ekLoad{card: "daily", key: ekBackup(2).key(1)})
	b.made(ekRun{n: 3})
	older("123", 2, 1)
	older("456")
	b.completed(suRun{file: suFile{"daily", 2}, gen: 2})
	older("123", 2, 1) // a new set-up takes no key off a card
	b.loaded(ekLoad{card: "daily", setup: 2, key: ekBackup(1).key(1)})
	older("123", 2, 1) // the order is that of the keys, and each stands once
	b.made(ekRun{n: 4})
	older("123", 2, 1) // a key that no load named is not one that the card may hold
	// the card file got another name: the serial is the same card, so its loads under both names count
	b.completed(suRun{file: suFile{"spare", 1}})
	b.loaded(ekLoad{card: "spare", key: ekBackup(3).key(1)})
	older("123", 3, 2, 1)
	older("0123", 3, 2, 1)
}

func (b *ekBundle) loaded(l ekLoad) {
	b.t.Helper()
	folder := b.folder("apply")
	if l.serial == "" {
		l.serial = "123"
	}
	change := ekChange(files.ChangeLoadEncryptionKey, "cards/"+l.card)
	plan := &files.Plan{
		Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: b.end,
		CardLoad: &files.CardLoad{Card: l.card, Serial: l.serial, Generation: max(l.setup, 1), Touch: "on", Key: l.key, Replaces: l.replaces},
	}
	b.finish(folder, plan, &files.Record{Applied: change, Artifacts: []files.FileRef{}})
}

func (b *ekBundle) read() *personalstate.Facts {
	b.t.Helper()
	f, err := b.facts()
	if err != nil {
		b.t.Fatal(err)
	}
	return f
}

func ekNumbers(keys []*personalstate.EncryptionKey) []string {
	var out []string
	for _, k := range keys {
		out = append(out, k.Path)
	}
	return out
}

func ekWant(t *testing.T, got personalstate.Encryption, current ekBackup, replaced, candidates []ekBackup) {
	t.Helper()
	paths := func(l []ekBackup) []string {
		var out []string
		for _, n := range l {
			out = append(out, n.ref().Path)
		}
		return out
	}
	switch {
	case current == 0:
		if got.Current != nil {
			t.Errorf("current: %+v, want none", got.Current)
		}
	case got.Current == nil || got.Current.Path != current.ref().Path || got.Current.SHA256 != current.ref().SHA256 || got.Current.Fingerprint != current.fingerprint():
		t.Errorf("current: %+v, want backup %d", got.Current, current)
	}
	if r := ekNumbers(got.Replaced); !slices.Equal(r, paths(replaced)) {
		t.Errorf("replaced: %v, want %v", r, replaced)
	}
	if c := ekNumbers(got.Candidates); !slices.Equal(c, paths(candidates)) {
		t.Errorf("candidates: %v, want %v", c, candidates)
	}
}

func TestTheEncryptionKeysOfAHistory(t *testing.T) {
	b := ekNew(t)
	ekWant(t, b.read().Encryption, 0, nil, nil)
	b.stopped(ekRun{n: 1})
	ekWant(t, b.read().Encryption, 0, nil, []ekBackup{1})
	b.made(ekRun{n: 1, finishes: true})
	ekWant(t, b.read().Encryption, 1, nil, nil)
	b.made(ekRun{n: 2})
	b.stopped(ekRun{n: 3, gen: 2})
	b.stopped(ekRun{n: 3, gen: 2, finishes: true}) // a finishing run that stopped lists the backup again
	f := b.read()
	ekWant(t, f.Encryption, 2, []ekBackup{1}, []ekBackup{3})
	if c := f.Encryption.Current; c.Generation != 1 || c.Created != "2026-11-14T10:00:00Z" || c.Ends != "2027-12-14T10:00:00Z" {
		t.Errorf("current: %+v", c)
	}
	b.made(ekRun{n: 3, gen: 2, finishes: true})
	f = b.read()
	ekWant(t, f.Encryption, 3, []ekBackup{1, 2}, nil)
	// each backup counts once: a finished candidate and one that was listed twice are not counted again
	if f.Encryption.Held != 3 {
		t.Errorf("held: %d", f.Encryption.Held)
	}
	b.stopped(ekRun{n: 4, gen: 3})
	b.made(ekRun{n: 5, gen: 3})
	if e := b.read().Encryption; e.Held != 5 || len(e.Candidates) != 0 {
		t.Errorf("held with a candidate that no make finished: %d", e.Held)
	}
	if f.Encryption.Current.Generation != 2 || f.Changes != 3 || f.Loads != nil {
		t.Errorf("facts: %+v", f)
	}
}

func TestWhatEachCardWasLoadedWith(t *testing.T) {
	b := ekNew(t)
	b.made(ekRun{n: 1})
	b.completed(suRun{file: suFile{"daily", 1}})
	b.completed(suRun{file: suFile{"daily", 2}, serial: "456"})
	b.completed(suRun{file: suFile{"spare", 1}})
	b.loaded(ekLoad{card: "daily", key: ekBackup(1).key(1)})
	b.loaded(ekLoad{card: "daily", serial: "456", key: ekBackup(1).key(1)})
	b.loaded(ekLoad{card: "spare", key: ekBackup(1).key(1)})
	b.made(ekRun{n: 2})
	old := ekBackup(1).key(1)
	b.loaded(ekLoad{card: "spare", key: ekBackup(2).key(1), replaces: []files.LoadKey{old}})

	want := func(f *personalstate.Facts, card, serial string, n ekBackup, setup int64) {
		t.Helper()
		got, ok := f.LoadedOf(card, serial)
		switch {
		case n == 0:
			if ok {
				t.Errorf("%s %s: %+v, want not loaded", card, serial, got)
			}
		case !ok || got.Key != n.key(1) || got.SetupGeneration != setup || got.Touch != "on" || got.Ceremony == "":
			t.Errorf("%s %s: %+v, %v, want backup %d in set-up generation %d", card, serial, got, ok, n, setup)
		}
	}
	f := b.read()
	want(f, "daily", "123", 1, 1)
	want(f, "daily", "456", 1, 1)
	want(f, "spare", "123", 2, 1)
	if f.LoadCount != 4 || f.Setups != 3 || f.CompletedApplies != 3 || f.Others != 1 || f.Changes != 2 {
		t.Errorf("counts: %+v", f)
	}

	// A card that was reset and set up again holds no key; the other card of that name keeps it.
	b.completed(suRun{file: suFile{"daily", 3}, gen: 2})
	f = b.read()
	want(f, "daily", "123", 0, 0)
	want(f, "daily", "456", 1, 1)
	// A load that was made on the set-up before does not count.
	b.loaded(ekLoad{card: "daily", setup: 1, key: ekBackup(2).key(1)})
	want(b.read(), "daily", "123", 0, 0)
	b.loaded(ekLoad{card: "daily", setup: 2, key: ekBackup(2).key(1)})
	want(b.read(), "daily", "123", 2, 2)
}

func TestTheEncryptionKeysThatDoNotFollow(t *testing.T) {
	loadedWith := func(key files.LoadKey, replaces []files.LoadKey) func(b *ekBundle) {
		return func(b *ekBundle) { b.loaded(ekLoad{card: "daily", key: key, replaces: replaces}) }
	}
	unknown := ekBackup(9).key(1)
	cases := map[string]struct {
		build func(b *ekBundle)
		want  error
	}{
		"a lower generation": {func(b *ekBundle) { b.made(ekRun{n: 1, gen: 2}); b.made(ekRun{n: 2}) }, personalstate.ErrKeyGenerationDown},
		"a lower generation than a candidate": {func(b *ekBundle) { b.stopped(ekRun{n: 1, gen: 2}); b.made(ekRun{n: 2}) },
			personalstate.ErrKeyGenerationDown},
		"a backup listed before": {func(b *ekBundle) { b.stopped(ekRun{n: 1}); b.made(ekRun{n: 1}) }, personalstate.ErrBackupNotNew},
		"a finished backup that no run left": {func(b *ekBundle) { b.made(ekRun{n: 1, finishes: true}) },
			personalstate.ErrBackupNoCandidate},
		"a finished backup of another generation": {func(b *ekBundle) {
			b.stopped(ekRun{n: 1})
			b.made(ekRun{n: 1, gen: 2, finishes: true})
		}, personalstate.ErrBackupNoCandidate},
		"a candidate that a later make left behind": {func(b *ekBundle) {
			b.stopped(ekRun{n: 1})
			b.made(ekRun{n: 2})
			b.made(ekRun{n: 1, finishes: true})
		}, personalstate.ErrBackupNoCandidate},
		"a load of a backup that no record lists": {loadedWith(unknown, nil), personalstate.ErrLoadNotABackup},
		"a load of a candidate": {func(b *ekBundle) {
			b.stopped(ekRun{n: 9})
			loadedWith(unknown, nil)(b)
		}, personalstate.ErrLoadNotABackup},
		"a load of another generation": {loadedWith(ekBackup(1).key(2), nil), personalstate.ErrLoadNotABackup},
		"a load that replaces a key that no make left": {loadedWith(ekBackup(1).key(1), []files.LoadKey{unknown}),
			personalstate.ErrLoadNotABackup},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := ekNew(t)
			if strings.HasPrefix(name, "a load ") {
				b.made(ekRun{n: 1})
			}
			c.build(b)
			f, err := b.facts()
			var pe *personalstate.Error
			if f != nil || !errors.Is(err, c.want) || !errors.As(err, &pe) {
				t.Errorf("ReadFacts = %v, %v, want %v", f, err, c.want)
			}
		})
	}
}

func TestTheLimitsOfEncryptionKeysAndLoads(t *testing.T) {
	tooMany := func(t *testing.T, b *ekBundle, want error) {
		t.Helper()
		f, err := b.facts()
		var pe *personalstate.Error
		if f != nil || !errors.Is(err, want) || !errors.Is(err, personalstate.ErrTooManyApplies) || errors.As(err, &pe) {
			t.Errorf("ReadFacts = %v, %v, want %v", f, err, want)
		}
	}
	t.Run("keys", func(t *testing.T) {
		b := ekNew(t)
		for i := range personalstate.MaxEncryptionKeys {
			b.stopped(ekRun{n: ekBackup(i + 1)})
		}
		if n := len(b.read().Encryption.Candidates); n != personalstate.MaxEncryptionKeys {
			t.Fatalf("%d candidates", n)
		}
		b.stopped(ekRun{n: ekBackup(personalstate.MaxEncryptionKeys + 1)})
		tooMany(t, b, personalstate.ErrTooManyEncryptionKeys)
	})
	t.Run("keys at the limit, listed again and finished", func(t *testing.T) {
		b := ekNew(t)
		for i := range personalstate.MaxEncryptionKeys {
			b.stopped(ekRun{n: ekBackup(i + 1)})
		}
		b.stopped(ekRun{n: 1, finishes: true}) // the candidate is listed a second time
		if n := len(b.read().Encryption.Candidates); n != personalstate.MaxEncryptionKeys {
			t.Fatalf("%d candidates", n)
		}
		b.made(ekRun{n: 2, finishes: true})
		ekWant(t, b.read().Encryption, 2, nil, nil)
	})
	t.Run("loads", func(t *testing.T) {
		b := ekNew(t)
		b.made(ekRun{n: 1})
		for range personalstate.MaxCardLoads {
			b.loaded(ekLoad{card: "daily", key: ekBackup(1).key(1)})
		}
		if n := b.read().LoadCount; n != personalstate.MaxCardLoads {
			t.Fatalf("%d loads", n)
		}
		b.loaded(ekLoad{card: "daily", key: ekBackup(1).key(1)})
		tooMany(t, b, personalstate.ErrTooManyCardLoads)
	})
}

// A make after the adoption of a key is a change of that key: it writes the next trust set and its backup.
func TestAMakeIsAChangeOfTheAdoptedKey(t *testing.T) {
	dir := quAdopt(t, quKeyOf(t, 0))
	read := func() (*personalstate.State, error) { return personalstate.Read(context.Background(), quFS(t, dir)) }
	before, err := read()
	if err != nil {
		t.Fatal(err)
	}
	b := &ekBundle{suBundle: &suBundle{t: t, dir: dir, end: before.Last, made: 5000}, sets: 1}
	digest := before.Sets[0].CertificateSHA256
	set := "trust/2-" + digest[:8]
	var refs []files.FileRef
	for _, ext := range []string{".asc", ".pgp"} {
		data := quRead(t, filepath.Join(dir, filepath.FromSlash(before.SetDir), before.Fingerprint+ext))
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(set)), 0o755); err != nil {
			t.Fatal(err)
		}
		b.put(set+"/"+before.Fingerprint+ext, data)
		refs = append(refs, files.FileRef{Path: set + "/" + before.Fingerprint + ext, SHA256: files.Digest(data)})
	}
	folder := b.folder("apply")
	plan := b.makePlan(folder, ekRun{n: 1})
	plan.Root.OpenPGP, plan.EncryptionKey.Fingerprint = before.Fingerprint, before.Fingerprint
	b.put(ekBackup(1).ref().Path, ekBackup(1).data())
	b.finish(folder, plan, &files.Record{
		Applied: plan.Applies, Root: plan.Root, TrustSequence: 2, Artifacts: append([]files.FileRef{ekBackup(1).ref()}, refs...),
	})
	after, err := read()
	if err != nil {
		t.Fatal(err)
	}
	if after.Facts.Phase() != personalstate.PhaseChanged || after.Changes != 1 || after.SetDir != set ||
		after.Facts.Newest.Kind != personalstate.KindEncryption || after.Facts.Encryption.Current == nil {
		t.Errorf("after a make: %+v", after.Facts)
	}
}
