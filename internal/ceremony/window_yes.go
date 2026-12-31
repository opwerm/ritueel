package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// Window asks a person for the yes in the window of the app (record 0018, rule 7). The engine knows no page: the
// implementation stands beside it. A person who says no, or closes the window, is an error that wraps [ErrNotConfirmed].
// Any other error is a window that could not ask.
type Window interface {
	// Sign asks for the yes to a plan that signs. The person types the name, or the address when the page cannot show the
	// name (record 0029). A click alone is never this yes.
	Sign(ctx context.Context, q WindowQuestion) (WindowAnswer, error)
	// Begin asks for the yes to a step that signs nothing. A button is enough for it.
	Begin(ctx context.Context, q WindowQuestion) (WindowAnswer, error)
}

// WindowQuestion is what the window shows for one yes.
type WindowQuestion struct {
	// Title and Button are what a step does and what its button says. A plan that signs has neither.
	Title, Button string
	// Name is the name of the root, the person or the project, and Email the first e-mail address of the key.
	Name, Email string
	// Words are the lines that a person at a terminal reads before the yes, in order.
	Words []string
	// Signatures is how many signatures the plan makes, and Cards are the cards that it uses.
	Signatures int
	Cards      []WindowCard
	// Digest is the whole digest of the plan.
	Digest string
	// Again reads the plan, the wanted files and the rest of the bundle once more, and returns the digest only when nothing
	// changed since the question was made. The engine calls it itself after the answer, so a window that does not call it
	// takes nothing away.
	Again func(context.Context) (string, error)
}

// WindowCard is a card that a plan uses.
type WindowCard struct{ Name, Serial string }

// WindowAnswer is a yes. It holds the digest that the window showed, and not what was typed.
type WindowAnswer struct {
	Digest string
	// ByEmail is true when the person typed the address and not the name.
	ByEmail bool
}

// askWindow is the confirmation of a run in the window. The word of the record is kept in the run.
func (r *run) askWindow() error {
	c := &r.in.Confirm
	settings, err := r.ownSettings()
	if err != nil {
		return err
	}
	q := WindowQuestion{
		Name: settings.Name, Email: settings.ReleaseAddress, Words: r.console.linesFrom(r.shownFrom),
		Signatures: len(r.plan.Plan.Signatures), Cards: windowCards(r.plan), Digest: r.plan.SHA256,
	}
	if p := settings.Person; p != nil {
		q.Name, q.Email = p.Name, p.Address
	}
	q.Title, q.Button = stepWords(r.plan)
	if c.said, err = askInWindow(r.ctx, r.in.Writer.FS, r.console, c.Window, q, r.shownFiles()); err != nil {
		return err
	}
	r.confirmedText = r.plan.SHA256
	return nil
}

// ownSettings reads ritueel.yaml from the copies of the run, which are the bytes that the plan was made from.
func (r *run) ownSettings() (*wanted.Settings, error) {
	for _, f := range r.copies {
		if f.Path == wanted.SettingsPath {
			s, err := wanted.ParseSettings(f.Path, f.Data)
			if err != nil {
				return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
			}
			return s, nil
		}
	}
	return nil, errors.New("ceremony: the plan has no copy of ritueel.yaml, so there is no name to ask for, and nothing was written")
}

// shownFiles are the files that must stand in the bundle as the plan has them when the question is made: the wanted files of
// a direct apply, or the folder of a saved plan.
func (r *run) shownFiles() map[string]string {
	at, out := "", map[string]string{}
	if r.in.Saved {
		dir := historyDir + "/" + r.plan.Name + "/"
		at, out[dir+files.PlanFile] = dir+files.WantedDir+"/", r.plan.SHA256
	}
	for _, f := range r.copies {
		out[at+f.Path] = files.Digest(f.Data)
	}
	return out
}

// stepWords are the title and the button of a plan that signs nothing, and empty for every other plan: a plan of a kind that
// is not named here is asked for with a typed name, whatever it holds.
func stepWords(p *PlanOut) (title, button string) {
	d := p.Plan
	switch {
	case len(d.Signatures) > 0:
		return "", ""
	case d.CardSetup != nil:
		return "Set up the card " + d.CardSetup.Card, "Set up " + d.CardSetup.Card
	case d.CardLoad != nil:
		return "Put the encryption key on the card " + d.CardLoad.Card, "Put the key on " + d.CardLoad.Card
	case d.CardAdoption != nil:
		return "Make the root card " + d.CardAdoption.Card + " ready", "Make " + d.CardAdoption.Card + " ready"
	case d.CardSecretsAnswer != nil:
		return "Answer the request for the secrets of the card " + d.CardSecretsAnswer.Card, "Answer the request"
	}
	return "", ""
}

// windowCards are the cards of a plan, in the order in which the plan names them.
func windowCards(p *PlanOut) []WindowCard {
	var out []WindowCard
	add := func(name, serial string) {
		if c := (WindowCard{name, serial}); serial != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	signer := func(s *files.RootSigner) {
		if s != nil {
			add(s.Card, s.Serial)
		}
	}
	d := p.Plan
	if b := p.Bindings; b != nil {
		signer(b.RootCard)
		add("the card that makes the keys", b.CardSerial)
	}
	if k := d.ChangesSubkeys(); k != nil {
		signer(k.RootCard)
	}
	if k := d.EncryptionKey; k != nil {
		signer(k.RootCard)
	}
	if x := d.Renewal; x != nil {
		add(x.Card, x.CardSerial)
	}
	if b := d.MainKeyBirth; b != nil {
		for _, k := range b.Keys {
			add(k.Card, k.Serial)
		}
	}
	if b := d.CompanyBirth; b != nil {
		for _, k := range b.Keys {
			add(k.Card, k.Serial)
		}
	}
	if a := d.CompanyAdd; a != nil {
		for _, k := range a.Signers {
			add(k.Card, k.CardSerial)
		}
		add(a.Key.Card, a.Key.Serial)
	}
	if r := d.CompanyRetire; r != nil {
		for _, k := range r.Signers {
			add(k.Card, k.CardSerial)
		}
	}
	if s := d.CardSetup; s != nil {
		add(s.Card, s.Serial)
	}
	if l := d.CardLoad; l != nil {
		add(l.Card, l.Serial)
	}
	if a := d.CardAdoption; a != nil {
		add(a.Card, a.Serial)
	}
	return out
}

// askInWindow asks w and returns the word of the record. A question with a Button is a step that signs nothing. shown are
// files with their digests that must stand in the bundle before anything is asked. The whole bundle is read before the
// question and after the answer, and any difference refuses: a yes is only for what was shown. The caller judges the state
// of the bundle once more before it writes, as after a yes at a terminal.
func askInWindow(ctx context.Context, fsys fsx.FS, out *Console, w Window, q WindowQuestion, shown map[string]string) (string, error) {
	if isNilValue(w) {
		return "", errors.New("ceremony: there is no window to ask in, and nothing was written")
	}
	before := readDigests(fsys)
	for _, path := range slices.Sorted(maps.Keys(shown)) {
		if before[path] != shown[path] {
			return "", changedAfter(path)
		}
	}
	digest := q.Digest
	var changed error
	q.Again = func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if changed == nil { // a difference that was seen once stays a refusal
			changed = before.compare(readDigests(fsys))
		}
		if changed != nil {
			return "", changed
		}
		return digest, nil
	}
	again := q.Again
	ask, word := w.Sign, files.ConfirmedName
	if q.Button != "" {
		ask, word = w.Begin, files.ConfirmedButton
	}
	var answer WindowAnswer
	err := guard("window", func() (e error) { answer, e = ask(ctx, q); return e })
	switch {
	case ctx.Err() != nil:
		return "", ctx.Err()
	case changed != nil:
		return "", changed
	case errors.Is(err, ErrNotConfirmed):
		out.Err("not confirmed: the person did not say yes in the window")
		return "", ErrNotConfirmed
	case err != nil:
		return "", fmt.Errorf("the window could not ask for the yes, and nothing was written: %w", err)
	case answer.Digest != digest:
		out.Err("not confirmed: the answer of the window is not for this plan")
		return "", ErrNotConfirmed
	}
	if _, err := again(ctx); err != nil {
		return "", err
	}
	switch {
	case word == files.ConfirmedButton:
		out.Err("confirmed with the button of the window: this step signs nothing")
	case answer.ByEmail:
		word = files.ConfirmedEmail
		out.Err("confirmed by typing the e-mail address of the key in the window")
	default:
		out.Err("confirmed by typing the name in the window")
	}
	return word, nil
}

// bundleDigests is the digest of each file of a bundle by its path. An entry that cannot be read is kept with a mark.
type bundleDigests map[string]string

// digestFolders are the folders of a bundle that a plan and its state come from. The cards seen and the drills are reports
// that another command may add at any time, and a folder that is not of the bundle says nothing here.
var digestFolders = []string{"want", "requests", "roots", "sealed", historyDir, "trust"}

// readDigests reads the files of the bundle.
func readDigests(fsys fsx.FS) bundleDigests {
	s := bundleDigests{}
	s.file(fsys, wanted.SettingsPath)
	for _, dir := range digestFolders {
		s.folder(fsys, dir, 1)
	}
	return s
}

func (s bundleDigests) folder(fsys fsx.FS, dir string, depth int) {
	ents, err := fsx.ReadDir(fsys, dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil || depth > files.MaxPathElements:
		s[dir] = "cannot be read"
		return
	}
	s[dir] = "folder"
	for _, e := range ents {
		if path := dir + "/" + e.Name(); e.IsDir() {
			s.folder(fsys, path, depth+1)
		} else {
			s.file(fsys, path)
		}
	}
}

func (s bundleDigests) file(fsys fsx.FS, path string) {
	data, err := fsx.ReadFile(fsys, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		s[path] = "cannot be read"
	default:
		s[path] = files.Digest(data)
	}
}

// compare refuses when now is not s, and names the first path that differs.
func (s bundleDigests) compare(now bundleDigests) error {
	if maps.Equal(s, now) {
		return nil
	}
	all := maps.Clone(s)
	maps.Copy(all, now)
	for _, path := range slices.Sorted(maps.Keys(all)) {
		if s[path] != now[path] {
			return changedAfter(path)
		}
	}
	return nil
}

// changedAfter is the refusal of a yes for something that was not shown.
func changedAfter(path string) error {
	return refused(ReasonBundleChanged, "%s changed after the plan was shown, so the yes is not for it; ask for the plan again", jsonset.EscapeExact(path))
}
