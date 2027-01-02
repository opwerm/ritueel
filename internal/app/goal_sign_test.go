//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/window"
)

// signer is what the walker of a test says in the steps of "sign an intermediate".
type signer struct {
	program, file string
	// no answers the comparison with a no, and later is the card that is not put back.
	no, later bool
	// ranges are the ranges of addresses that the person lists in the limits.
	ranges []string
}

const wishToSign = `{"goal":"sign","key":"owner-1/root-main"}`

// files puts the files of a request into the folder Downloads of the person.
func (r *rig) files(files map[string][]byte) {
	r.t.Helper()
	for path, data := range files {
		if err := os.WriteFile(r.computer.at("Downloads", filepath.Base(path)), data, 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
}

// signStep does what a page of "sign an intermediate" asks for, and reports false for any other state.
func (r *rig) signStep(v View, act func(string)) bool {
	g, s := v.Goal, r.sign
	if s == nil {
		return false
	}
	if v.Choose != nil {
		names := []string{s.file}
		place := r.computer.at("Downloads")
		if v.Choose.Kind == chooseAnswerPlace {
			place, names = r.computer.at("Documents"), []string{}
		}
		text, err := json.Marshal(map[string]any{"do": "choose-use", "place": place, "names": names})
		if err != nil {
			r.t.Fatal(err)
		}
		act(string(text))
		return true
	}
	if g == nil || !g.Open || g.Now.Phase != PhaseForm || g.Now.Ask != nil {
		return false
	}
	var now SignNow
	if root := g.Now.Root; root != nil && root.Sign != nil {
		now = *root.Sign
	}
	switch g.Steps[g.At].base().Kind {
	case StepSignProgram:
		act(`{"do":"sign-program","id":"` + s.program + `"}`)
	case StepSignGet:
		act(`{"do":"sign-have-files"}`)
	case StepSignOpen:
		switch {
		case now.Refused != nil:
			act(`{"do":"sign-end"}`)
		case now.Request != nil:
			act(`{"do":"sign-request-yes"}`)
		default:
			act(`{"do":"sign-choose"}`)
		}
	case StepSignLimits:
		// as the page sends it: the ranges are there also when there is none
		ranges, err := json.Marshal(append([]string{}, s.ranges...))
		if err != nil {
			r.t.Fatal(err)
		}
		act(`{"do":"sign-limits","names":["mesh.example.org"],"ranges":` + string(ranges) + `,"use":"servers"}`)
	case StepSignCompare:
		switch {
		case now.Differs:
			act(`{"do":"sign-end"}`)
		case s.no:
			act(`{"do":"sign-compared","same":false}`)
		default:
			act(`{"do":"sign-compared","same":true}`)
		}
	case StepSignAnswer:
		act(`{"do":"sign-answer-save"}`)
	case StepSignInstall:
		act(`{"do":"sign-installed"}`)
	case StepCardBack:
		if s.later {
			act(`{"do":"card-is-back","placed":false}`)
		} else {
			act(`{"do":"card-is-back","placed":true}`)
		}
	default:
		return false
	}
	return true
}

// aRoot is a rig with a certificate root that was made, and that asks for the goal "sign an intermediate" next.
func aRoot(t *testing.T) (*rig, *Sitting) {
	t.Helper()
	r := newRig(t)
	r.want = rootWish
	s := r.start()
	r.walk(finished)
	r.mu.Lock()
	r.states = nil
	r.mu.Unlock()
	return r, s
}

func (r *rig) signPlan(wish string) SignPlan {
	r.t.Helper()
	m, err := window.NewMessage(wish)
	if err != nil {
		r.t.Fatal(err)
	}
	p, err := r.s.Preview(context.Background(), m)
	if err != nil {
		r.t.Fatal(err)
	}
	return p.(SignPlan)
}

// startSign starts the goal as the page of the key does.
func (r *rig) startSign() {
	r.t.Helper()
	n, _ := r.view(0)
	if err := r.do(`{"do":"change","want":` + wishToSign + `}`); err != nil {
		r.t.Fatal(err)
	}
	// the goal is led beside this: wait until the page shows it
	for {
		var v View
		if n, v = r.view(n); v.Goal != nil {
			return
		}
	}
}

// over is a state in which no goal is left.
func over(v View) bool { return v.Goal == nil && v.Choose == nil }

func (r *rig) bundle() string { return r.keeper.book.Owners[0].Bundles[0] }

// The whole goal "sign an intermediate" with a plain request: the program, the request, the limits, the comparison, one root card,
// and the answer. Then the same service is not signed again.
func TestTheWholeGoalOfAnIntermediateFromAPlainRequest(t *testing.T) {
	r, _ := aRoot(t)
	r.files(requesttest.NewPlain(t, "mesh").Files())
	p := r.signPlan(wishToSign)
	if !p.CanStart || p.NotBuilt != signTestOnly || strings.Contains(p.Ready, ".;") || len(p.Rows) != 5 {
		t.Fatalf("the plan %s", asJSON(t, p))
	}
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
	r.startSign()
	var touches []int
	r.on = func(v View) {
		if g := v.Goal; g != nil {
			if step, ok := g.Steps[g.At].(*TouchStep); ok && g.Now.Phase == PhaseRun && len(g.Now.Lines) > 0 {
				touches = append(touches, step.Touches)
			}
		}
	}
	v := r.walk(over)
	if v.Just == nil || v.Just.Made != wayRoot {
		t.Fatalf("the end %s; said %q; faults %v", asJSON(t, v), r.person.said, r.faults)
	}
	if len(touches) == 0 || touches[0] != signTouches {
		t.Errorf("touches %v", touches)
	}
	data, err := os.ReadFile(r.computer.at("Documents", "mesh.cert.pem"))
	if err != nil {
		data, err = os.ReadFile(filepath.Join(r.keeper.dir, "places", "Blue stick", "mesh.cert.pem"))
	}
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !slices.Equal(cert.PermittedDNSDomains, []string{"mesh.example.org"}) || !cert.IsCA {
		t.Errorf("the certificate %v", err)
	}
	r.holdViews(map[string]func(View) bool{
		"sign-program": at(StepSignProgram, PhaseForm),
		"sign-compare": at(StepSignCompare, PhaseForm),
		"sign-answer":  at(StepSignAnswer, PhaseForm),
		"sign-install": at(StepSignInstall, PhaseForm),
	})
	if len(r.faults) > 0 {
		t.Errorf("faults %v", r.faults)
	}
}

// The ranges of addresses that the person lists go into the certificate, and the yes says them.
func TestAnIntermediateWithRangesOfAddresses(t *testing.T) {
	r, _ := aRoot(t)
	r.files(requesttest.NewPlain(t, "mesh").Files())
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem", ranges: []string{"192.0.2.0/24"}}
	r.startSign()
	var shown []string
	var sure []string
	r.on = func(v View) {
		g := v.Goal
		if g == nil {
			return
		}
		if root := g.Now.Root; root != nil && root.Sign != nil && root.Sign.Limits != nil {
			shown = root.Sign.Limits.Ranges
		}
		if step, ok := g.Steps[g.At].(*TouchStep); ok && len(step.Sure) > 0 {
			sure = step.Sure
		}
	}
	v := r.walk(over)
	if v.Just == nil {
		t.Fatalf("the end %s; said %q; faults %v", asJSON(t, v), r.person.said, r.faults)
	}
	if !slices.Equal(shown, []string{"192.0.2.0/24"}) {
		t.Errorf("the pages show the ranges %v", shown)
	}
	if said := strings.Join(sure, " "); !strings.Contains(said, "the addresses 192.0.2.0/24") || !strings.Contains(said, "No other IP address.") {
		t.Errorf("the yes covers %q", sure)
	}
	data, err := os.ReadFile(filepath.Join(r.bundle(), "requests", "mesh", "mesh.cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(cert.PermittedIPRanges) != 1 || cert.PermittedIPRanges[0].String() != "192.0.2.0/24" {
		t.Errorf("the certificate %v", err)
	}
}

// A request with a proof, from sluis: no limits are asked, and the answer is two files.
func TestTheWholeGoalOfAnIntermediateFromARequestWithAProof(t *testing.T) {
	r, _ := aRoot(t)
	r.files(requesttest.New(t, "mail", "mail.example.org").Files())
	r.sign = &signer{program: "sluis", file: "mail.csr.pem", later: true}
	r.startSign()
	v := r.walk(over)
	if v.Just == nil {
		t.Fatalf("the end %s; said %q; faults %v", asJSON(t, v), r.person.said, r.faults)
	}
	for _, state := range r.states {
		if state.Goal != nil && state.Goal.Steps[state.Goal.At].base().Kind == StepSignLimits {
			t.Fatal("limits were asked for a request with a proof")
		}
	}
	for _, name := range []string{"mail.cert.pem", "mail.result.json"} {
		if !exists(filepath.Join(r.bundle(), "requests", "mail", name)) {
			t.Errorf("no %s", name)
		}
	}
	// the root goal left one card of its own to put away, and the line of the calendar
	rest := others(v.Left, leftCalendar, leftInstallRoot)
	if n := len(rest); n != 2 || calendarLine(v) == nil || rest[n-1] != (Left{Kind: leftCardPlace, Card: "root-a", ApartFrom: "root-b"}) {
		t.Errorf("left %v", v.Left)
	}
}

// A no to the comparison signs nothing, writes nothing, and the request can be tried again.
func TestANoToTheComparisonSignsNothing(t *testing.T) {
	r, _ := aRoot(t)
	r.files(requesttest.NewPlain(t, "mesh").Files())
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem", no: true}
	r.startSign()
	v := r.walk(over)
	if v.Just != nil || r.keeper.book.Plan != nil {
		t.Errorf("the end %s", asJSON(t, v))
	}
	for _, rel := range []string{"requests/mesh", "want/delegations/mesh.yaml"} {
		if exists(filepath.Join(r.bundle(), rel)) {
			t.Errorf("%s is there", rel)
		}
	}
	r.sign.no = false
	r.startSign()
	if v := r.walk(over); v.Just == nil {
		t.Fatalf("the second try %s; said %q", asJSON(t, v), r.person.said)
	}
}

// What ritueel does not take, before any card.
func TestRequestsThatTheGoalRefuses(t *testing.T) {
	r, _ := aRoot(t)
	proved := requesttest.New(t, "mail", "mail.example.org")
	r.files(proved.Files())
	r.files(map[string][]byte{"alone.csr.pem": proved.CSR, "broken.csr.pem": []byte("no request")})
	for _, c := range []struct{ program, file, why string }{
		{"openbao", "mail.csr.pem", refusedOtherProgram},
		{"sluis", "alone.csr.pem", refusedNoProof},
		{"openbao", "broken.csr.pem", refusedDamaged},
	} {
		r.sign = &signer{program: c.program, file: c.file}
		r.mu.Lock()
		r.states = nil
		r.mu.Unlock()
		r.startSign()
		if v := r.walk(over); v.Just != nil {
			t.Errorf("%s: signed", c.file)
		}
		if !slices.ContainsFunc(r.states, func(v View) bool {
			g := v.Goal
			return g != nil && g.Now.Root != nil && g.Now.Root.Sign != nil && g.Now.Root.Sign.Refused != nil && g.Now.Root.Sign.Refused.Why == c.why
		}) {
			t.Errorf("%s with %s: not refused as %s", c.file, c.program, c.why)
		}
	}
}

// A service that has a certificate gets no second one here: the goal names apply, which renews it.
func TestTheGoalDoesNotRenewAnIntermediate(t *testing.T) {
	r, _ := aRoot(t)
	p := r.signPlan(`{"goal":"sign","key":"owner-1/root-main","service":"mesh"}`)
	if p.CanStart || p.Why != renewalElsewhere || !strings.Contains(p.Why, "ritueel apply") {
		t.Errorf("the plan %s", asJSON(t, p))
	}
}

// The plan file keeps the name of the service, so a name that could be a serial number is not taken.
func TestARequestNamedLikeASerialNumberIsNotTaken(t *testing.T) {
	r, _ := aRoot(t)
	files := requesttest.NewPlain(t, "mesh").Files()
	for path, data := range files {
		delete(files, path)
		files[strings.Replace(path, "mesh.", "mesh-20261230.", 1)] = data
	}
	r.files(files)
	r.sign = &signer{program: "openbao", file: "mesh-20261230.csr.pem"}
	r.startSign()
	r.walk(func(v View) bool { return len(r.person.said) > 0 })
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, "six digits") {
		t.Errorf("said %q", r.person.said)
	}
	r.stop()
}

// sluisNamed is a request with a proof under the name that sluis gives it, with six digits in a row in the digits of its digest.
func sluisNamed(t *testing.T) (*requesttest.Request, string) {
	t.Helper()
	for {
		req := requesttest.New(t, "mail", "mail.example.org")
		block, _ := pem.Decode(req.CSR)
		sum := sha256.Sum256(block.Bytes)
		if digits := hex.EncodeToString(sum[:4]); digitRow.MatchString(digits) {
			return req, "dev-node-a-" + digits
		}
	}
}

// under are the files of a request under another name.
func under(req *requesttest.Request, name string) map[string][]byte {
	files := map[string][]byte{}
	for path, data := range req.Files() {
		files[strings.Replace(filepath.Base(path), "mail.", name+".", 1)] = data
	}
	return files
}

// sluis ends the name of a request in digits of its digest. Such a name is taken with six digits in a row, and the answer keeps it.
func TestARequestNamedBySluisIsSigned(t *testing.T) {
	r, _ := aRoot(t)
	req, name := sluisNamed(t)
	r.files(under(req, name))
	r.sign = &signer{program: "sluis", file: name + ".csr.pem"}
	r.startSign()
	v := r.walk(func(v View) bool { return over(v) || len(r.person.said) > 0 })
	if v.Just == nil {
		t.Fatalf("the end %s; said %q; faults %v", asJSON(t, v), r.person.said, r.faults)
	}
	for _, file := range []string{name + ".cert.pem", name + ".result.json"} {
		if !exists(filepath.Join(r.bundle(), "requests", name, file)) {
			t.Errorf("no %s", file)
		}
	}
}

// The digits of a name count only for the request that they are of, and only at its end.
func TestANameOfSluisThatDoesNotFitIsNotTaken(t *testing.T) {
	req, name := sluisNamed(t)
	other := requesttest.New(t, "mail", "mail.example.org")
	digits := name[strings.LastIndexByte(name, '-')+1:]
	for what, c := range map[string]struct {
		program, name string
		req           *requesttest.Request
		mine          bool
	}{
		"its own":             {"sluis", name, req, true},
		"another key":         {"sluis", name, other, false},
		"a serial in front":   {"sluis", "node-31415926-" + digits, req, false},
		"no hyphen before it": {"sluis", "node" + digits, req, false},
		"another program":     {"openbao", name, req, false},
	} {
		r := &request{stem: c.name, csr: c.req.CSR}
		if got := mayKeepName(guide.RequestID(c.program), r); got != c.mine {
			t.Errorf("%s: taken %t", what, got)
		}
	}
	r, _ := aRoot(t)
	r.files(under(other, name))
	r.sign = &signer{program: "sluis", file: name + ".csr.pem"}
	r.startSign()
	r.walk(func(v View) bool { return over(v) || len(r.person.said) > 0 })
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, "six digits") {
		t.Errorf("said %q", r.person.said)
	}
	r.stop()
}

// meshDelegation is the wanted file that the goal writes for the plain request of "mesh" with the limits of the test.
const meshDelegation = "version: 1\ntype: x509-intermediate\nroot: x509\npermitted_dns_names: [\"mesh.example.org\"]\n" +
	"plain_request: true\ncertificates_for: servers\n"

// put writes files of the bundle, as the person did before the goal.
func (r *rig) put(files map[string][]byte) {
	r.t.Helper()
	for rel, data := range files {
		path := filepath.Join(r.bundle(), rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
}

// same holds the files of the bundle to the bytes that the person had put there.
func (r *rig) same(files map[string][]byte) {
	r.t.Helper()
	for rel, data := range files {
		if have, err := os.ReadFile(filepath.Join(r.bundle(), rel)); err != nil || string(have) != string(data) {
			r.t.Errorf("%s is not as it was: %v", rel, err)
		}
	}
}

// What the person put into the bundle before the goal, for apply, stays there byte for byte: after a refusal of the ceremony,
// after a "no" to the comparison, and when it says something else than the goal would.
func TestTheGoalRemovesAndReplacesOnlyWhatItWrote(t *testing.T) {
	plain, proved := requesttest.NewPlain(t, "mesh"), requesttest.New(t, "mail", "mail.example.org")
	// a second request that waits, with a name before the others, makes the plan of the ceremony refuse
	waiting := map[string][]byte{"requests/aaa/aaa.csr.pem": []byte("no request"), "want/delegations/aaa.yaml": []byte("version: 1\n")}
	mine := map[string][]byte{"requests/mesh/mesh.csr.pem": plain.CSR, "want/delegations/mesh.yaml": []byte(meshDelegation)}
	proofed := proved.Files()

	for name, tc := range map[string]struct {
		program, file string
		there         map[string][]byte
		no, refused   bool
		absent        []string
	}{
		"the same files, refused":        {program: "openbao", file: "mesh.csr.pem", there: mine, refused: true},
		"the same files, a no":           {program: "openbao", file: "mesh.csr.pem", there: mine, no: true},
		"a request and a proof, refused": {program: "sluis", file: "mail.csr.pem", there: proofed, refused: true},
		"another request": {program: "openbao", file: "mesh.csr.pem",
			there: map[string][]byte{"requests/mesh/mesh.csr.pem": requesttest.NewPlain(t, "mesh").CSR}, absent: []string{"want/delegations/mesh.yaml"}},
		"other limits": {program: "openbao", file: "mesh.csr.pem",
			there: map[string][]byte{"want/delegations/mesh.yaml": []byte("version: 1\n")}, absent: []string{"requests/mesh"}},
		"another proof": {program: "sluis", file: "mail.csr.pem",
			there: map[string][]byte{"requests/mail/mail.proof.json": []byte("{}")}, absent: []string{"requests/mail/mail.csr.pem", "want/delegations/mail.yaml"}},
		"only its own, refused": {program: "openbao", file: "mesh.csr.pem", there: map[string][]byte{}, refused: true,
			absent: []string{"requests/mesh", "want/delegations/mesh.yaml"}},
		"its own beside a delegation that was there": {program: "openbao", file: "mesh.csr.pem",
			there: map[string][]byte{"want/delegations/mesh.yaml": []byte(meshDelegation)}, refused: true, absent: []string{"requests/mesh"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := aRoot(t)
			r.files(plain.Files())
			r.files(proved.Files())
			r.put(tc.there)
			if tc.refused {
				r.put(waiting)
			}
			r.sign = &signer{program: tc.program, file: tc.file, no: tc.no}
			r.startSign()
			if v := r.walk(over); v.Just != nil || r.keeper.book.Plan != nil {
				t.Fatalf("the end %s", asJSON(t, v))
			}
			r.same(tc.there)
			if tc.refused {
				r.same(waiting)
			}
			for _, rel := range tc.absent {
				if exists(filepath.Join(r.bundle(), rel)) {
					t.Errorf("%s is there; said %q", rel, r.person.said)
				}
			}
		})
	}
}

// The goal is stopped at each step. Before the yes it is forgotten, and starting again does it; after that it goes on.
func TestTheIntermediateGoesOnAfterAStopAtEachStep(t *testing.T) {
	r, _ := aRoot(t)
	r.files(requesttest.NewPlain(t, "mesh").Files())
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
	r.startSign()
	stopped := map[string]bool{}
	for {
		var at string
		v := r.walk(func(v View) bool {
			if over(v) {
				return true
			}
			g := v.Goal
			if g == nil || v.Choose != nil || !g.Open || g.Now.Phase == PhaseWork || g.Now.Phase == PhaseRun {
				return false
			}
			at = g.Steps[g.At].base().Kind
			return !stopped[at]
		})
		if over(v) && v.Just != nil {
			break
		}
		stopped[at] = true
		r.stop()
		r.start()
		if r.keeper.book.Plan == nil {
			r.startSign()
		}
	}
	for _, kind := range []string{StepSignProgram, StepSignGet, StepSignOpen, StepSignLimits, StepSignCompare, "touch", StepSignAnswer, StepSignInstall, StepCardBack} {
		if !stopped[kind] {
			t.Errorf("not stopped at %s", kind)
		}
	}
}
