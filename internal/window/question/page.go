package question

import (
	"bytes"
	_ "embed" // The files of the page.
	"fmt"
	"html/template"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
)

const (
	// Origin is the origin of the page, as the browser reports it. The name does not exist anywhere (RFC 2606).
	Origin = "https://ask-ritueel.invalid"
	// Policy is the policy of the page (Content Security Policy). It loads its own script and style, and nothing else.
	Policy = "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; " +
		"frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'; sandbox allow-scripts allow-same-origin"
	// Binding is the name of the function through which the page speaks to the program.
	Binding = "ritueel"
)

// The files of the page.
var (
	//go:embed page.html
	pageText string
	//go:embed page.css
	style []byte
	//go:embed page.js
	script []byte

	page = template.Must(template.New("page").Parse(pageText))
)

// File is one file of the page.
type File struct {
	Type string
	Body []byte
}

// view is what the page shows. Every text that comes with a question went through [shownAs].
type view struct {
	Number        string
	Kind          string // form, plan, step, stop or quiet
	Title, Button string
	Lines         []string
	Digits        string // the last digits of the number on the card of a new PIN
	Fields        []fieldView
	Reason        string // why there is no field
	Rest          int64  // for how many milliseconds no key may be pressed before the quiet page says so, or 0
	// Of a plan and a step.
	Note, Parts, Digest string
	Name                string
	ByEmail             bool // Name is the e-mail address, because the page cannot show the name
	Signatures          int
	Cards               []Card
	Warned              []bool // as long as Lines: which of them stand out
	Destroys            bool
}

// fieldView is one field for a secret.
type fieldView struct {
	ID, Label, Hint, Problem string
	None, Short, Long        string
	Least, Most              int
}

// NameField is the field of the typed yes, with the reason why it is asked again.
func (v view) NameField() fieldView { return fieldView{ID: "field", Problem: v.Note} }

func (f field) view(at int) fieldView {
	id := "field"
	if at > 0 {
		id = fmt.Sprintf("field-%d", at+1)
	}
	return fieldView{
		ID: id, Label: shownAs(f.label), Hint: shownAs(f.hint), Problem: shownAs(f.problem),
		None: shownAs(f.none), Short: shownAs(f.short), Long: shownAs(f.long), Least: f.least, Most: f.most,
	}
}

// Get returns a file of the page for a path. The page itself is there only while something is open, while the desk is held
// and for a moment after a question. Each time it is asked for, it gets a new number and what was typed before is wiped. So
// the caller gives it only to the window itself. The quiet page of a held desk has no number, so nothing that it says
// counts. After a question it has one, and can say only that no key was pressed for a while.
func (d *Desk) Get(path string) (File, bool) {
	switch path {
	case "/page.css":
		return File{Type: "text/css; charset=utf-8", Body: style}, true
	case "/page.js":
		return File{Type: "text/javascript; charset=utf-8", Body: script}, true
	case "/":
		return d.page()
	}
	return File{}, false
}

func (d *Desk) page() (File, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	number := newNumber()
	v := view{Kind: "stop", Title: "ritueel cannot ask for a secret here", Reason: shownAs(d.why)}
	switch d.open {
	case nothing:
		if d.held == 0 && d.rest == 0 || d.closed != nil { // The memory of a closed desk is gone.
			return File{}, false
		}
		v = view{Kind: "quiet", Title: "ritueel is working", Rest: d.rest.Milliseconds()}
		if d.held > 0 {
			number, v.Rest = "", 0
		}
	case aForm:
		v = view{Kind: "form", Button: shownAs(d.form.button), Title: shownAs(d.form.title), Lines: escape(d.form.lines), Digits: shownAs(d.form.digits)}
		for i, f := range d.form.fields {
			v.Fields = append(v.Fields, f.view(i))
		}
	case aPlan:
		v = view{
			Kind: "plan", Button: "Yes, start", Title: "Say yes to this plan.",
			Note: d.note, Lines: escape(d.plan.Words), Parts: d.plan.parts(), Digest: d.plan.Digest, Signatures: d.plan.Signatures,
			Name: shownAs(d.plan.typed()), ByEmail: d.plan.ByEmail(),
		}
		v.Warned, v.Destroys = make([]bool, len(v.Lines)), d.plan.Destroys
		copy(v.Warned, d.plan.Warn)
		if d.plan.Destroys {
			v.Button = "Yes, delete"
		}
		if d.plan.Title != "" {
			v.Title = shownAs(d.plan.Title)
		}
		for _, c := range d.plan.Cards {
			v.Cards = append(v.Cards, Card{Name: shownAs(c.Name), Serial: shownAs(c.Serial)})
		}
	case aStep:
		v = view{
			Kind: "step", Button: shownAs(d.step.Button), Title: shownAs(d.step.Title), Lines: escape(d.step.Lines), Digest: d.step.Digest,
		}
	}
	d.wipe()
	d.number, v.Number = number, number
	var out bytes.Buffer
	if err := page.Execute(&out, v); err != nil {
		d.finish(outcome{err: err})
		return File{}, false
	}
	return File{Type: "text/html; charset=utf-8", Body: out.Bytes()}, true
}

func escape(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = shownAs(l)
	}
	return out
}

// shownAs writes a text so that no other text looks the same on the page. A character outside printable ASCII becomes
// \uXXXX and a byte that is not UTF-8 becomes \xNN, so a backslash of the text itself is doubled. A browser drops a space at
// an end and one after another space, so such a space becomes \x20.
func shownAs(text string) string {
	words := strings.Split(text, " ")
	var out strings.Builder
	for i, word := range words {
		if i > 0 {
			if words[i-1] == "" || i == len(words)-1 && word == "" {
				out.WriteString(`\x20`)
			} else {
				out.WriteByte(' ')
			}
		}
		out.WriteString(jsonset.EscapeExact(word))
	}
	return out.String()
}
