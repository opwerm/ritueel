package question

import (
	"bytes"
	_ "embed" // The files of the page.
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
	Number, Kind                   string
	Title, Label, Button           string
	Note, Reason, Parts            string
	Lines                          []string
	Cards                          []Card
	Root, Digest                   string
	Signatures                     int
	IsSecret, IsPlan, IsQuiet, Opt bool
}

// Get returns a file of the page for a path. The page itself is there only while something is open or the desk is held.
// Each time it is asked for, it gets a new number and what was typed before is wiped. So the caller gives it only to the
// window itself. The quiet page of a held desk has no number, so nothing that it says counts.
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
		if d.held == 0 || d.closed != nil { // The memory of a closed desk is gone.
			return File{}, false
		}
		number = ""
		v = view{Kind: "quiet", IsQuiet: true, Title: "ritueel is working"}
	case aSecret:
		v = view{
			Kind: "secret", IsSecret: true, Opt: d.secret.MayBeEmpty, Button: "Go on",
			Title: shownAs(d.secret.Title), Label: shownAs(d.secret.Label), Note: shownAs(d.secret.Note),
			Lines: escape(d.secret.Lines),
		}
	case aPlan:
		v = view{
			Kind: "plan", IsPlan: true, Button: d.plan.button(),
			Title: "Start this plan?", Note: d.note, Lines: escape(d.plan.Words), Parts: d.plan.parts(),
			Root: shownAs(d.plan.Root), Digest: d.plan.Digest, Signatures: d.plan.Signatures,
		}
		for _, c := range d.plan.Cards {
			v.Cards = append(v.Cards, Card{Name: shownAs(c.Name), Serial: shownAs(c.Serial)})
		}
	}
	d.typed.Wipe()
	d.size, d.number = 0, number
	v.Number = number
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
