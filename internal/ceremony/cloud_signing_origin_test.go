package ceremony_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// Where the key of a finished request comes from: a stopped ceremony of the same bundle, whose journal of births names it. The names start with cs.

// csStopped stops a ceremony after its request was written, since nobody touches the root card, and closes it.
func (w *csW) csStopped() *ceremony.PlanOut {
	w.t.Helper()
	w.cards[0].NoTouch()
	p, _, err := w.planRun()
	if err == nil {
		w.t.Fatal("the root card signed")
	}
	w.calm()
	w.now = w.now.Add(time.Hour)
	if out := w.close(p.Name); out.code != 0 {
		w.t.Fatalf("close: %s", out.stderr)
	}
	return p
}

// csRequest copies the finished request of another bundle.
func (w *csW) csRequest(from *csW) {
	for _, f := range []string{".proof.json", ".subkey.pgp"} {
		p := "requests/" + csName + "/" + csName + f
		w.write(p, string(from.read(p)))
	}
}

// csNotPlanned holds a refusal of the plan to its words, and to having asked the service nothing and written nothing.
func (w *csW) csNotPlanned(what string, words ...string) {
	w.t.Helper()
	before, sessions, calls := len(w.tree()), w.sessions, len(w.world.Calls())
	_, _, err := w.plan()
	cgRefused(w.t, what, err, ceremony.ReasonRequestRefused)
	if err != nil {
		w.says(err.Error(), words...)
		sbWords(w.t, what, err.Error())
	}
	if len(w.tree()) != before || w.sessions != sessions || len(w.world.Calls()) != calls {
		w.t.Errorf("%s: something was written or the service was asked", what)
	}
}

func TestARequestOfAnotherBundleIsNotBound(t *testing.T) {
	w := csNew(t)
	kept := qwSnapshot(t, w.root)
	w.csStopped()
	another := func(t *testing.T) *csW {
		n := csOf(&mrW{cgW: cgAt(t, qwRestore(t, kept)), cards: w.cards})
		n.world, n.now = w.world, w.now.Add(3*time.Hour)
		return n
	}
	t.Run("with no ceremony of its own", func(t *testing.T) {
		n := another(t)
		n.csRequest(w)
		n.csNotPlanned("a request of another bundle", "requests/"+csName, "no ceremony of this bundle made", "take the folder requests/"+csName+"/ away", "makes a key of its own")
		if n.rootSigns != 0 {
			t.Error("the root card signed")
		}
	})
	t.Run("with a stopped ceremony for the same entry", func(t *testing.T) {
		n := another(t)
		n.csStopped()
		own := n.read("requests/" + csName + "/" + csName + ".proof.json")
		n.csRequest(w)
		n.csNotPlanned("a request of another bundle", "no ceremony of this bundle made")
		if slices.Equal(own, n.read("requests/"+csName+"/"+csName+".proof.json")) {
			t.Error("the two bundles have one request")
		}
	})
}

func TestAStandingRequestThatCannotBeReadHasAWayOut(t *testing.T) {
	w := csNew(t)
	w.csStopped()
	w.write("requests/"+csName+"/"+csName+".proof.json", "{}\n")
	w.csNotPlanned("a request of junk", "the request requests/"+csName+" cannot be read", "take the folder requests/"+csName+"/ away", "makes a key of its own")
}

// A finished request whose entry was changed: the words say what differs and give both ways out, and both work.
func TestAStandingRequestWhoseEntryWasChanged(t *testing.T) {
	w := csNew(t)
	w.csStopped()
	kept, right := qwSnapshot(t, w.root), string(w.read("ritueel.yaml"))
	arn := w.world.ARNs()[0]
	elsewhere := strings.Repeat("9", 12)
	for name, c := range map[string]struct{ from, to, was string }{
		"signing role":  {klRole("release"), klRole("night"), klRole("release")},
		"deletion role": {klRole("key-deletion"), klRole("someone"), klRole("key-deletion")},
		"admin role":    {klRole("key-admin"), klRole("someone"), klRole("key-admin")},
		"Region":        {"region: " + klRegion, "region: eu-central-1", klRegion},
		"account":       {klAccount, elsewhere, klAccount},
	} {
		t.Run(name, func(t *testing.T) {
			w.write("ritueel.yaml", strings.ReplaceAll(right, c.from, c.to))
			w.csNotPlanned(name, "another "+name, c.was, "Put the entry "+csName+" back as it was", "a new name", klRole("key-deletion"), arn)
		})
	}
	w.write("ritueel.yaml", right)
	if p, _, err := w.planRun(); err != nil || p.CloudKey().KeyARN != arn {
		t.Errorf("put back as it was: %v\n%s", err, w.console)
	}
	w.clean("put back as it was")

	n := csOf(&mrW{cgW: cgAt(t, qwRestore(t, kept)), cards: w.cards}, csEntry("release-new", "night"))
	n.world, n.now = w.world, w.now.Add(time.Hour)
	p, _, err := n.planRun()
	if err != nil || p.CloudKey().KeyARN != "" || len(n.world.ARNs()) != 2 {
		t.Fatalf("a new name: %v, the keys %v\n%s", err, n.world.ARNs(), n.console)
	}
	if !n.exists("requests/" + csName) {
		t.Error("the old request is gone")
	}
	n.clean("a new name")
}

// A key of a stopped ceremony that no main key signed for is named beside every plan of a signing key, whatever the entry is called by then.
func TestAKeyThatWasLeftIsNamedAlsoUnderANewName(t *testing.T) {
	left := func(t *testing.T) (*csW, string) {
		w := csNew(t)
		w.world.Fail(kmstest.Fault{Action: "PutKeyPolicy", Times: 1})
		p, _, err := w.planRun()
		if err == nil {
			t.Fatal("the birth did not stop")
		}
		w.calm()
		w.now = w.now.Add(time.Hour)
		if out := w.close(p.Name); out.code != 0 {
			t.Fatalf("close: %s", out.stderr)
		}
		return w, w.world.ARNs()[0]
	}
	notes := func(w *csW) string { return strings.Join(w.suFind().Notes, "\n") }
	t.Run("the entry has a new name", func(t *testing.T) {
		w, arn := left(t)
		w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "name: "+csName, "name: release-new", 1))
		w.says(notes(w), arn, csName, klRole("key-deletion"))
	})
	t.Run("the entry is gone and another one stands", func(t *testing.T) {
		w, arn := left(t)
		w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), csEntry(csName, "release"), csEntry("nightly", "night"), 1))
		w.says(notes(w), arn, csName)
	})
	t.Run("the request of the old name stands", func(t *testing.T) {
		w := csNew(t)
		w.csStopped()
		if n := notes(w); n != "" {
			t.Errorf("a key that is bound next is named as left: %s", n)
		}
		w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "name: "+csName, "name: release-new", 1))
		w.says(notes(w), w.world.ARNs()[0], csName)
	})
	t.Run("a key that was bound", func(t *testing.T) {
		w := csNew(t, csEntry(csName, "release"))
		w.csStopped()
		if _, _, err := w.planRun(); err != nil {
			t.Fatal(err)
		}
		w.write("ritueel.yaml", string(w.read("ritueel.yaml"))+csEntry("nightly", "night"))
		w.now = w.now.Add(time.Hour)
		if n := notes(w); n != "" {
			t.Errorf("a bound key is named as left: %s", n)
		}
	})
}

// A key whose name did not come back can have the description of the key that is bound, since the entry keeps its name. So close and the plan give its
// tag, and say which key it is not: nobody may delete the good one for it.
func TestAKeyWithNoNameIsToldFromTheBoundOne(t *testing.T) {
	w := csNew(t, csEntry(csName, "release"))
	lost := func() (made string, closed qwOut) {
		t.Helper()
		before := w.world.ARNs()
		w.world.Fail(kmstest.Fault{Action: "CreateKey", After: true, Times: 1})
		p, _, err := w.planRun()
		if err == nil {
			t.Fatal("the birth did not stop")
		}
		w.calm()
		w.now = w.now.Add(time.Hour)
		for _, arn := range w.world.ARNs() {
			if !slices.Contains(before, arn) {
				k, _ := w.world.Get(arn)
				made = cloudkms.TagOpenPGPCreated + "=" + k.Tags[cloudkms.TagOpenPGPCreated]
			}
		}
		return made, w.close(p.Name)
	}
	first, out := lost()
	w.says(out.stderr, first)
	if strings.Contains(out.stderr, "it is not ") {
		t.Errorf("no key is bound yet: %s", out.stderr)
	}
	if _, _, err := w.planRun(); err != nil { // the entry keeps its name
		t.Fatal(err)
	}
	good := ""
	for _, arn := range w.world.ARNs() {
		if k, _ := w.world.Get(arn); cloudkms.TagOpenPGPCreated+"="+k.Tags[cloudkms.TagOpenPGPCreated] != first {
			good = arn
		}
	}
	w.write("ritueel.yaml", string(w.read("ritueel.yaml"))+csEntry("nightly", "night"))
	w.now = w.now.Add(time.Hour)
	w.says(strings.Join(w.suFind().Notes, "\n"), first, "\"a signing key of ritueel: "+csName+"\"", "it is not "+good)
	second, out := lost()
	w.says(out.stderr, second, "it is not "+good)
}

// csRecord changes the record of a completed ceremony, and the plan or the journal of births beside it, so that every digest is right again.
func (w *csW) csRecord(name string, plan, births func(string) string, record func(*files.Record)) {
	t := w.t
	t.Helper()
	dir := "history/" + name + "/"
	rec, err := files.ReadRecord(w.read(dir + files.RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if plan != nil {
		text := string(w.read(dir + files.PlanFile))
		data := plan(text)
		if data == text {
			t.Fatal("the plan did not change")
		}
		w.write(dir+files.PlanFile, data)
		a, err := files.ReadAttempt(w.read(dir + files.AttemptFile))
		if err != nil {
			t.Fatal(err)
		}
		rec.PlanSHA256, a.PlanSHA256 = files.Digest([]byte(data)), files.Digest([]byte(data))
		raw, err := a.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		w.write(dir+files.AttemptFile, string(raw))
		rec.AttemptSHA256 = files.Digest(raw)
	}
	if births != nil {
		text := string(w.read(dir + files.BirthsFile))
		data := births(text)
		if data == text {
			t.Fatal("the journal of births did not change")
		}
		w.write(dir+files.BirthsFile, data)
		rec.BirthsSHA256 = files.Digest([]byte(data))
	}
	if record != nil {
		record(rec)
	}
	raw, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	w.write(dir+files.RecordFile, string(raw))
}

// A record that binds a key of an earlier ceremony needs that ceremony in the history: closed, for the same entry, and with this key in its journal of
// births.
func TestTheHistoryNeedsTheCeremonyThatMadeAStandingKey(t *testing.T) {
	w := csNew(t)
	made := w.csStopped()
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("the ceremony: %v\n%s", err, w.console)
	}
	w.clean("the right record")
	kept := qwSnapshot(t, w.root)
	const says = "no closed ceremony before it made the signing key"
	swap := func(from, to string) func(string) string {
		return func(s string) string { return strings.ReplaceAll(s, from, to) }
	}
	other := strings.Repeat("cd", 32)
	for name, c := range map[string]struct {
		plan   func(string) string
		record func(*files.Record)
		says   string
	}{
		"another signing role": {plan: swap(klRole("release"), klRole("night")), says: says},
		"another entry":        {plan: swap(`"request":"`+csName+`"`, `"request":"another"`), says: says},
		"another time":         {plan: swap(`"created":"`+made.Plan.CeremonyTime+`"`, `"created":"2026-01-01T00:00:00Z"`), says: says},
		"another public key in the evidence": {record: func(r *files.Record) { r.Requests[0].Evidence["public_key_sha256"] = other },
			says: "the public key"},
		"another time, by the certificate": {plan: swap(`"created":"`+made.Plan.CeremonyTime+`"`, `"created":"2026-01-01T00:00:00Z"`),
			says: "the creation time of its signing key in its plan is not that of the subkey in the certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			n := csOf(&mrW{cgW: cgAt(t, qwRestore(t, kept)), cards: w.cards})
			n.csRecord(p.Name, c.plan, nil, c.record)
			if out := n.cli("", "check", "history"); out.code != cli.ExitRefused || !strings.Contains(out.stderr, c.says) {
				t.Errorf("%d %s", out.code, out.stderr)
			}
		})
	}
}

// The chain says which record is before another. A folder name does not: here the close has the earlier name and stands later in the chain.
func TestACloseThatWasAddedLaterMadeNoStandingKey(t *testing.T) {
	w := csNew(t)
	made := w.csStopped()
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("the ceremony: %v\n%s", err, w.console)
	}
	closes := ""
	for path := range w.tree() {
		_, in, _ := strings.Cut(path, "/history/")
		folder, ok := strings.CutSuffix(in, "/"+files.RecordFile)
		if !ok {
			continue
		}
		if rec := w.record(folder); rec.Closes != nil && rec.Closes.Ceremony == made.Name {
			closes = folder
		}
	}
	if closes == "" || closes >= p.Name {
		t.Fatalf("the close %q and the ceremony %q", closes, p.Name)
	}
	before := w.record(closes).PrevRecordSHA256
	w.csRecord(p.Name, nil, nil, func(r *files.Record) { r.PrevRecordSHA256 = before })
	w.csRecord(closes, nil, nil, func(r *files.Record) {
		r.PrevRecordSHA256 = files.Digest(w.read("history/" + p.Name + "/" + files.RecordFile))
	})
	if out := w.cli("", "check", "history"); out.code != cli.ExitRefused || !strings.Contains(out.stderr, "no closed ceremony before it made the signing key") {
		t.Errorf("%d %s", out.code, out.stderr)
	}
}

// The public key in the journal of births, in the evidence of the request and in the certificate is one key.
func TestTheHistoryHoldsThePublicKeyOfASigningKey(t *testing.T) {
	w := csNew(t)
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("the ceremony: %v\n%s", err, w.console)
	}
	w.clean("the right record")
	kept, other := qwSnapshot(t, w.root), strings.Repeat("cd", 32)
	births := func(s string) string {
		return regexp.MustCompile(`"public_key_sha256":"[0-9a-f]{64}"`).ReplaceAllString(s, `"public_key_sha256":"`+other+`"`)
	}
	evidence := func(r *files.Record) { r.Requests[0].Evidence["public_key_sha256"] = other }
	for name, c := range map[string]struct {
		births func(string) string
		record func(*files.Record)
		says   string
	}{
		"in the journal of births":        {births, nil, "the public key in its journal of births is not that of the evidence"},
		"in the evidence":                 {nil, evidence, "the public key in its journal of births is not that of the evidence"},
		"in the journal and the evidence": {births, evidence, "is not that of the subkey in the certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			n := csOf(&mrW{cgW: cgAt(t, qwRestore(t, kept)), cards: w.cards})
			n.csRecord(p.Name, nil, c.births, c.record)
			if out := n.cli("", "check", "history"); out.code != cli.ExitRefused || !strings.Contains(out.stderr, c.says) {
				t.Errorf("%d %s", out.code, out.stderr)
			}
		})
	}
}
