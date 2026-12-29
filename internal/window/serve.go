package window

import (
	"encoding/json"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"strings"

	"ritueel.id/ritueel/internal/window/question"
)

// appPolicy is the policy of the app page. The sandbox takes new windows, dialogs and downloads from it: a window of its
// own could cover the question page.
const appPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; sandbox allow-scripts allow-same-origin allow-forms"

// powers takes from both pages what no page of ritueel needs: the clipboard, the whole screen, a window above the others,
// the sight of the screen, and the devices. A paste into a field by the person is not one of them, and neither is the old
// command that copies what is selected after a click: no policy of the browser covers it. The policy has no name for the
// picture-in-picture window of a document, which package browser switches off.
const powers = "clipboard-read=(), clipboard-write=(), fullscreen=(), picture-in-picture=(), display-capture=(), camera=(), " +
	"microphone=(), usb=(), hid=(), serial=(), bluetooth=()"

// stepPath is where the app page asks for a step: POST with the JSON object {"step":"name"}.
const stepPath = "/step"

// maxStep is the most bytes of such a request.
const maxStep = 256

// stepName is the form of the name of a step.
var stepName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// types are the kinds of files that an app page has. A file of another kind is not given out.
var types = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

// request is what the window asks for.
type request struct {
	address, method string
	body            string
	// page is true when the window itself goes there, and false for a part of a page and for a frame.
	page bool
}

// answer is what the window gets.
type answer struct {
	code    int
	headers [][2]string
	body    []byte
}

func reply(code int, kind, policy string, body []byte) answer {
	return answer{code: code, body: body, headers: [][2]string{
		{"Content-Type", kind},
		{"Content-Security-Policy", policy},
		{"Permissions-Policy", powers},
		{"Cache-Control", "no-store"},
		{"Referrer-Policy", "no-referrer"},
		{"X-Content-Type-Options", "nosniff"},
		{"Cross-Origin-Resource-Policy", "same-origin"},
	}}
}

func plain(code int, policy, text string) answer {
	return reply(code, "text/plain; charset=utf-8", policy, []byte(text+"\n"))
}

// server answers the requests of the window from memory.
type server struct {
	app  fs.FS
	desk *question.Desk
	// step gives a step to the program. It returns false when the program cannot take one now.
	step func(name string) bool
	// place is the address of the app page where the window was last.
	place func() string
}

// serve answers one request. ok is false for an address that is not ritueel's: it is refused.
func (s server) serve(r request) (a answer, ok bool) {
	u, err := url.Parse(r.address)
	if err != nil || u.User != nil {
		return answer{}, false
	}
	switch u.Scheme + "://" + u.Host {
	case question.Origin:
		return s.question(r, u.Path), true
	case AppOrigin:
		if u.Path == stepPath {
			return s.takeStep(r), true
		}
		return s.file(r, u.Path), true
	}
	return answer{}, false
}

func (s server) question(r request, name string) answer {
	// The page goes to the window only, never to a frame or to a script that asks for it.
	if r.method != "GET" || (name == "/") != r.page {
		return plain(403, question.Policy, "refused")
	}
	f, ok := s.desk.Get(name)
	if !ok && r.page {
		// The person went back in the history to a question that has ended.
		a := plain(303, question.Policy, "no question is open")
		a.headers = append(a.headers, [2]string{"Location", s.place()})
		return a
	}
	if !ok {
		return plain(404, question.Policy, "no such file")
	}
	return reply(200, f.Type, question.Policy, f.Body)
}

func (s server) file(r request, name string) answer {
	if r.method != "GET" {
		return plain(405, appPolicy, "refused")
	}
	if name == "" || name == "/" {
		name = "/index.html"
	}
	kind, known := types[path.Ext(name)]
	name = strings.TrimPrefix(name, "/")
	if !known || !fs.ValidPath(name) {
		return plain(404, appPolicy, "no such file")
	}
	body, err := fs.ReadFile(s.app, name)
	if err != nil {
		return plain(404, appPolicy, "no such file")
	}
	return reply(200, kind, appPolicy, body)
}

func (s server) takeStep(r request) answer {
	var asked struct {
		Step string `json:"step"`
	}
	if r.method != "POST" || r.page || len(r.body) > maxStep || json.Unmarshal([]byte(r.body), &asked) != nil || !stepName.MatchString(asked.Step) {
		return plain(400, appPolicy, "this is not a step")
	}
	if s.desk.Open() || s.desk.Held() || !s.step(asked.Step) {
		return plain(409, appPolicy, "another step is open")
	}
	return plain(202, appPolicy, "taken")
}
