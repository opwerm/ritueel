package ceremony_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/openpgp"
)

// The tests of the plan of a key that a card makes. The names start with cb. No card is opened: the plan needs none.

const cbSerial = "12345678"

// cbCard writes the card file of the name with the serial, with leading zeros as a person may write it.
func (w *cgW) cbCard(name, serial string) {
	w.write("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	w.cardSetUp(name, serial)
}

// cbWant writes a delegation with the member touch for the card; its card file holds the serial.
func (w *cgW) cbWant(name, capability, touch, card, serial string) {
	w.cbCard(card, serial)
	w.write("want/delegations/"+name+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+capability+"\ncard: "+card+"\ntouch: "+touch+"\n")
}

// cbTwo is a bundle that asks for a signing and an SSH key on one card.
func cbTwo(t testing.TB) *cgW {
	w := cgNew(t)
	w.cbWant("daily", "sign", "off", "day", "0"+cbSerial)
	w.cbWant("ssh", "authenticate", "on", "day", "0"+cbSerial)
	return w
}

func cbWords(p *ceremony.PlanOut) string { return strings.Join(p.Words(), "\n") }

func cbHas(t testing.TB, p *ceremony.PlanOut, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !slices.Contains(p.Words(), line) {
			t.Errorf("the words lack the line %q:\n%s", line, cbWords(p))
		}
	}
}

func TestThePlanOfOneKeyThatACardMakes(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
	p, found := w.mustPlan()
	if !found.MakesKeys() || !p.MakesKeys() {
		t.Fatal("the plan makes no key")
	}
	at := p.Time.Format("2006-01-02T15:04:05Z")
	want := ceremony.CardBirth{Label: "A", Purpose: "openpgp-sign", Store: "openpgp-card", Place: cbSerial + "/signature", Algorithm: "ECDSA P-384", CreationTime: at, Touch: "on"}
	if len(p.CardBirths) != 1 || fmt.Sprintf("%+v", p.CardBirths[0]) != fmt.Sprintf("%+v", want) {
		t.Errorf("births %+v, want %+v", p.CardBirths, want)
	}
	s := p.Bindings.Subkeys[0]
	if s.Fingerprint != "" || s.Store != "openpgp-card" || s.Request != "daily" || s.Created != at || p.Bindings.CardSerial != cbSerial {
		t.Errorf("the subkey %+v", s)
	}
	back, bind := p.BindSignatures[0], p.BindSignatures[1]
	if len(p.BindSignatures) != 2 || back.Kind != files.KindSubkeyBackSignature || !back.Derived || back.Key != "" || back.TBSSHA256 != "" || back.N != 1 {
		t.Errorf("the back signature %+v", back)
	}
	if bind.Kind != files.KindSubkeyBinding || !bind.Derived || bind.TBSSHA256 != "" || bind.Key != p.Bindings.Fingerprint || bind.NotAfter != s.Ends || bind.N != 2 {
		t.Errorf("the binding %+v", bind)
	}
	if p.Plan.Touches != 1 || len(p.Plan.Births) != 1 || len(p.Plan.Inputs) != 0 {
		t.Errorf("the plan reads as %+v", p.Plan)
	}
	var paths []string
	for _, f := range p.Wanted {
		paths = append(paths, f.Path)
	}
	if !slices.Contains(paths, "want/cards/day.yaml") {
		t.Errorf("the wanted files %v lack the card", paths)
	}
	cbHas(t, p,
		"subkey 1: a new key that the card day makes, for the delegation daily, capability sign, made "+at+", ends "+s.Ends,
		"subkey 1: ECDSA P-384, in the signature slot of the card with the serial "+cbSerial,
		"subkey 1: touch on: the card asks for a touch at each use",
		"subkey 1: the signature slot must be empty; a run refuses a card that holds a key there",
		"signatures: 2; 2 of them cover a key that a card makes, so they are derived and have no digest yet; the others are fixed now",
		"signature 1: subkey-back-signature of daily, by the new key on the card, dated "+at+", derived",
		"signature 2: subkey-binding of daily, valid from "+at+" to "+s.Ends+", derived",
		"touches: 1, one for the back signature of each new key whose touch is on or cached",
		"writes requests/daily/daily.proof.json",
		"writes requests/daily/daily.subkey.pgp",
	)
	if strings.Contains(cbWords(p), "DESTROYS") || strings.Contains(cbWords(p), "compare this fingerprint") {
		t.Errorf("the words:\n%s", cbWords(p))
	}
	// read back: the same plan
	again, err := ceremony.ReadPlanOut(p.JSON)
	if err != nil || again.SHA256 != p.SHA256 || cbWords(again) != cbWords(p) {
		t.Errorf("the plan read back: %v", err)
	}
}

func TestThePlanOfTwoKeysOnOneCard(t *testing.T) {
	t.Parallel()
	w := cbTwo(t)
	p, _ := w.mustPlan()
	if len(p.CardBirths) != 2 || p.CardBirths[0].Place != cbSerial+"/signature" || p.CardBirths[1].Place != cbSerial+"/authentication" ||
		p.CardBirths[1].Purpose != "openpgp-authenticate" || p.Plan.Touches != 1 || len(p.BindSignatures) != 4 {
		t.Errorf("births %+v, signatures %+v, touches %d", p.CardBirths, p.BindSignatures, p.Plan.Touches)
	}
	cbHas(t, p, "subkey 1: touch off: the card asks for no touch", "subkey 2: ECDSA P-384, in the authentication slot of the card with the serial "+cbSerial)
	w.cbWant("daily", "sign", "cached", "day", cbSerial)
	p, _ = w.mustPlan()
	if p.Plan.Touches != 2 {
		t.Errorf("touches %d with on and cached", p.Plan.Touches)
	}
	cbHas(t, p, "subkey 1: touch cached: the card asks for a touch, and for no other for a short time after it")
}

func TestAStandingRequestIsBoundAndNoKeyIsMade(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	r := w.request("daily", "sign")
	before, _ := w.mustPlan()
	// the same delegation with touch: the key of the request is in a file, which shows no touch, so it is refused and no key is made in its place
	w.cbWant("daily", "sign", "on", "day-daily", cbCardSerialOf(t, w, "day-daily"))
	_, _, err := w.plan()
	cgRefused(t, "a key in a file where a touch is asked for", err, ceremony.ReasonRequestRefused)
	w.delegation("daily", "sign")
	p, _ := w.mustPlan()
	if p.MakesKeys() || p.Bindings.Subkeys[0].Fingerprint != r.Fingerprint || p.Bindings.CardSerial != "" || p.Plan.Touches != 0 {
		t.Errorf("a standing request: %+v", p.Bindings)
	}
	if bytes.Contains(p.JSON, []byte(`"births"`)) || bytes.Contains(p.JSON, []byte(`"derived"`)) || bytes.Contains(before.JSON, []byte(`"card_serial"`)) {
		t.Errorf("a plan with no birth has the members of one: %s", p.JSON)
	}
	// mixed: a standing request on one card and a birth on another
	w.cbWant("ssh", "authenticate", "off", "day", cbSerial)
	p, _ = w.mustPlan()
	if len(p.CardBirths) != 1 || p.CardBirths[0].Purpose != "openpgp-authenticate" || len(p.Plan.Inputs) != 2 || p.Plan.Touches != 0 {
		t.Fatalf("mixed: %+v %+v", p.CardBirths, p.Plan)
	}
	kinds := []string{p.BindSignatures[0].Kind, p.BindSignatures[1].Kind, p.BindSignatures[2].Kind}
	if !slices.Equal(kinds, []string{files.KindSubkeyBackSignature, files.KindSubkeyBinding, files.KindSubkeyBinding}) || p.BindSignatures[1].TBSSHA256 == "" || !p.BindSignatures[2].Derived {
		t.Errorf("the signatures %+v", p.BindSignatures)
	}
	cbHas(t, p, "signatures: 3; 2 of them cover a key that a card makes, so they are derived and have no digest yet; the others are fixed now", "touches: 0, one for the back signature of each new key whose touch is on or cached")
}

// cbCardSerialOf is the serial that the card file of the name holds.
func cbCardSerialOf(t testing.TB, w *cgW, name string) string {
	t.Helper()
	_, after, _ := strings.Cut(string(w.read("want/cards/"+name+".yaml")), `serial: "`)
	serial, _, ok := strings.Cut(after, `"`)
	if !ok {
		t.Fatal("no serial")
	}
	return serial
}

// The card that is first by its name takes its keys, whatever the names of the delegations are, and the keys of the other cards are left out.
func TestKeysOnTwoCardsAreMadeOnTheFirstCardByName(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.cbWant("auth", "authenticate", "on", "spare", "999")
	w.cbWant("daily", "sign", "on", "day", cbSerial)
	w.cbWant("sign", "sign", "on", "spare", "999")
	p, found := w.mustPlan()
	if len(p.CardBirths) != 1 || p.CardBirths[0].Place != cbSerial+"/signature" || p.Bindings.CardSerial != cbSerial {
		t.Errorf("births %+v", p.CardBirths)
	}
	for _, name := range []string{"auth", "sign"} {
		if got := suLeft(found, "delegations/"+name); got != "one ceremony makes the keys of one card: run apply again after it" {
			t.Errorf("%s: %q", name, got)
		}
	}
	if again, err := ceremony.ReadPlanOut(p.JSON); err != nil || again.SHA256 != p.SHA256 {
		t.Errorf("the plan read back: %v", err)
	}
	// a card that must be set up first: its set-up is planned, and the plan is read back
	w.asNew = true
	w.cbWant("early", "sign", "on", "candle", "777")
	p, found = w.suPlan()
	suApplies(t, found, "candle")
	if suLeft(found, "delegations/early") != "set up the card candle first, then run apply again" ||
		suLeft(found, "delegations/daily") != "one ceremony makes the keys of one card: run apply again after it" {
		t.Errorf("leaves out %v", found.LeavesOut)
	}
	if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
		t.Errorf("the plan read back: %v", err)
	}
}

func TestADelegationWithoutTouchIsStillLeftOut(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.delegation("daily", "sign")
	f, err := w.find()
	if err != nil || !f.Nothing() || f.MakesKeys() {
		t.Fatalf("%v %+v", err, f)
	}
}

// The extension of a key comes after the back signature and before the binding, and its numbers follow.
func TestAKeyIsExtendedBetweenTheBackSignatureAndTheBinding(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.cbWant("daily", "sign", "on", "day", cbSerial)
	w.now = w.state().End.AddDate(0, -1, 0)
	w.validUntil(w.now.AddDate(2, 0, 0).Format("2006-01-02"))
	p, _ := w.mustPlan()
	if p.Bindings.Extension == nil || p.BindSignatures[0].Kind != files.KindSubkeyBackSignature || p.BindSignatures[1].Kind != files.KindPrimarySelfSignature ||
		p.BindSignatures[1].N != 2 || p.BindSignatures[len(p.BindSignatures)-1].Kind != files.KindSubkeyBinding {
		t.Errorf("the signatures %+v", p.BindSignatures)
	}
}

// cbStopped leaves a closed attempt of a plan with a birth: the attempt and the journal as a run would write them, then close.
func cbStopped(w *cgW, lines ...files.BirthLine) string {
	w.t.Helper()
	p, found := w.mustPlan()
	w.save(p, found)
	attempt, err := canonjson.Marshal(&files.Attempt{Version: 1, Ceremony: p.Name, PlanSHA256: p.SHA256, Root: "A", StartedAt: p.Time.Format("2006-01-02T15:04:05Z")})
	if err != nil {
		w.t.Fatal(err)
	}
	var journal []byte
	for _, l := range lines {
		l.At = p.Time.Format("2006-01-02T15:04:05Z")
		b, err := l.Canonical()
		if err != nil {
			w.t.Fatal(err)
		}
		journal = append(append(journal, b...), '\n')
	}
	dir := "history/" + p.Name + "/"
	w.write(dir+files.AttemptFile, string(attempt))
	w.write(dir+files.BirthsFile, string(journal))
	w.write(dir+files.SignaturesFile, "")
	if out := w.close(p.Name); out.code != cgOK {
		w.t.Fatalf("close: %d %s %s", out.code, out.stdout, out.stderr)
	}
	w.clean("after the close")
	return p.Name
}

func cbLine(purpose, slot, digest string) files.BirthLine {
	return files.BirthLine{Label: "A", Purpose: purpose, Store: "openpgp-card", Place: cbSerial + "/" + slot, PublicKeySHA256: digest}
}

func TestWhatClosedAttemptsLeftInASlotIsNamed(t *testing.T) {
	t.Parallel()
	w := cbTwo(t)
	oldKey := strings.Repeat("ab", 32)
	first := cbStopped(w, cbLine("openpgp-sign", "signature", oldKey))
	w.now = w.now.Add(3600e9)
	p, _ := w.mustPlan()
	daily, ssh := p.CardBirths[0], p.CardBirths[1]
	if !slices.Equal(daily.Destroys, []ceremony.OldKey{{Ceremony: first, PublicKeySHA256: oldKey}}) || len(daily.Unjournaled) != 0 {
		t.Errorf("the signature slot: %+v", daily)
	}
	if len(ssh.Destroys) != 0 || !slices.Equal(ssh.Unjournaled, []string{first}) {
		t.Errorf("the authentication slot: %+v", ssh)
	}
	cbHas(t, p,
		"subkey 1: DESTROYS a key: the closed attempt "+first+" made it, it was never bound, and the digest of its public key is "+oldKey,
		"subkey 1: a run refuses any other key in the signature slot",
		"subkey 1: when you confirm, you agree that the keys named here are destroyed",
		"subkey 2: DESTROYS a key that shows no fingerprint of its own: a key of the closed attempt "+first+" may be in the authentication slot",
	)
	if strings.Contains(cbWords(p), "slot must be empty") {
		t.Errorf("a slot with a key to destroy is said to be empty:\n%s", cbWords(p))
	}

	// a second closed attempt with no line: the slot may hold the key of the first or one of the second
	second := cbStopped(w)
	w.now = w.now.Add(3600e9)
	p, _ = w.mustPlan()
	daily = p.CardBirths[0]
	if len(daily.Destroys) != 1 || !slices.Equal(daily.Unjournaled, []string{second}) {
		t.Errorf("the signature slot after the second close: %+v", daily)
	}

	// another card: what stood on the first card says nothing of it
	w.cbWant("daily", "sign", "off", "other", "77")
	w.cbWant("ssh", "authenticate", "on", "other", "77")
	p, _ = w.mustPlan()
	for _, b := range p.CardBirths {
		if len(b.Destroys)+len(b.Unjournaled) != 0 {
			t.Errorf("another card: %+v", b)
		}
	}
}

// A key that the certificate holds was bound, and a line of its digest destroys nothing.
func TestAKeyThatWasBoundIsNeverNamed(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("first", "sign")
	w.mustRun()
	var bound []string
	r := packet.NewOpaqueReader(bytes.NewReader(w.state().Certificate))
	for {
		p, err := r.Next()
		if err != nil {
			break
		}
		var buf bytes.Buffer
		if p.Tag != 14 || p.Serialize(&buf) != nil {
			continue
		}
		sub, err := openpgp.ReadSubkey(buf.Bytes())
		if err != nil {
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(sub.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		bound = append(bound, files.Digest(der))
	}
	if len(bound) == 0 {
		t.Fatal("the certificate has no P-384 subkey")
	}
	w.now = w.now.Add(3600e9)
	w.cbWant("daily", "sign", "off", "day", cbSerial)
	cbStopped(w, cbLine("openpgp-sign", "signature", bound[len(bound)-1]))
	w.now = w.now.Add(3600e9)
	p, _ := w.mustPlan()
	if b := p.CardBirths[0]; len(b.Destroys)+len(b.Unjournaled) != 0 {
		t.Errorf("a bound key is named: %+v", b)
	}
}

func TestAClosedAttemptThatCannotBeReadStopsThePlan(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.cbWant("daily", "sign", "off", "day", cbSerial)
	name := cbStopped(w)
	w.write("history/"+name+"/"+files.BirthsFile, "not a line\n")
	w.now = w.now.Add(3600e9)
	w.cjRefusedByHistory()
	// a closing record from before the journal members holds no digest of the journal
	w.cjOldRecord()
	if _, _, err := w.plan(); err == nil || !strings.Contains(err.Error(), "what stands in a slot of a card is not known") {
		t.Errorf("a damaged journal: %v", err)
	}
}

// A journal that lists a key in a slot for which the plan of the attempt has no birth, or another birth, or too many lines, is damage.
func TestAClosedAttemptWhoseJournalIsNotItsPlanStopsThePlan(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.cbWant("daily", "sign", "off", "day", cbSerial)
	name := cbStopped(w)
	w.cbWant("ssh", "authenticate", "off", "day", cbSerial)
	w.now = w.now.Add(3600e9)
	digest := strings.Repeat("ab", 32)
	w.write("history/"+name+"/"+files.BirthsFile, "a line added after the close\n")
	w.cjRefusedByHistory()
	// a closing record from before the journal members holds no digest of the journal
	w.cjOldRecord()
	elsewhere := cbLine("openpgp-sign", "signature", digest)
	elsewhere.Place = "77/signature"
	otherLabel := cbLine("openpgp-sign", "signature", digest)
	otherLabel.Label = "B"
	for what, lines := range map[string][]files.BirthLine{
		"a slot with no planned birth": {cbLine("openpgp-authenticate", "authentication", digest)},
		"another label":                {otherLabel},
		"another purpose":              {cbLine("openpgp-authenticate", "signature", digest)},
		"too many lines":               slices.Repeat([]files.BirthLine{elsewhere}, files.MaxJournalLines+1),
	} {
		var journal []byte
		for _, l := range lines {
			l.At = "2026-11-14T10:00:00Z"
			b, err := l.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			journal = append(append(journal, b...), '\n')
		}
		w.write("history/"+name+"/"+files.BirthsFile, string(journal))
		if _, _, err := w.plan(); err == nil || !strings.Contains(err.Error(), "what stands in a slot of a card is not known") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// A run that wrote its trust set, stopped and was closed bound its key: it is never named for destruction, and a set that cannot be read stops the plan.
func TestAKeyOfAClosedTrustSetIsNeverNamed(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("first", "sign")
	p, _ := w.mustRun()
	if err := os.Remove(filepath.Join(w.dir(), "history", p.Name, files.RecordFile)); err != nil {
		t.Fatal(err)
	}
	if out := w.close(p.Name); out.code != cgOK {
		t.Fatalf("close: %d %s %s", out.code, out.stdout, out.stderr)
	}
	w.clean("after the close")
	set := "trust/" + w.newSet("2-")
	certPath := set + "/" + w.state().Fingerprint + ".pgp"
	held := map[string]bool{}
	for _, d := range cbDigests(t, w.state().Certificate) {
		held[d] = true
	}
	var closedOnly []string
	for _, d := range cbDigests(t, w.read(certPath)) {
		if !held[d] {
			closedOnly = append(closedOnly, d)
		}
	}
	if len(closedOnly) != 1 {
		t.Fatalf("the closed set binds %d P-384 keys of its own", len(closedOnly))
	}
	for _, path := range []string{"requests/first", "want/delegations/first.yaml"} {
		if err := os.RemoveAll(filepath.Join(w.dir(), filepath.FromSlash(path))); err != nil {
			t.Fatal(err)
		}
	}
	w.now = w.now.Add(3600e9)
	w.cbWant("daily", "sign", "off", "day", cbSerial)
	cbStopped(w, cbLine("openpgp-sign", "signature", closedOnly[0]))
	w.now = w.now.Add(3600e9)
	p, _ = w.mustPlan()
	if b := p.CardBirths[0]; len(b.Destroys)+len(b.Unjournaled) != 0 {
		t.Errorf("a bound key is named: %+v", b)
	}

	// the set cannot be read: the last read of its certificate, which is the one of the plan, gives other bytes
	find := func(st *qsFSState) error {
		st.arm()
		_, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: &qsFS{in: w.fs(), st: st}, Now: func() time.Time { return w.now }})
		return err
	}
	count := &qsFSState{}
	if err := find(count); err != nil {
		t.Fatal(err)
	}
	reads := 0
	for _, o := range count.ops() {
		if strings.HasPrefix(o, "read read ") && strings.HasSuffix(o, certPath) {
			reads++
		}
	}
	if reads == 0 {
		t.Fatalf("the certificate of the closed set was not read: %v", count.ops())
	}
	if err := find(&qsFSState{flip: certPath, flipAt: reads}); err == nil || !strings.Contains(err.Error(), "which keys were bound is not known") {
		t.Errorf("a closed set that cannot be read: %v", err)
	}
}

// cbDigests are the digests of the P-384 subkeys of a certificate, as a birth journal gives them.
func cbDigests(t testing.TB, cert []byte) []string {
	t.Helper()
	var out []string
	r := packet.NewOpaqueReader(bytes.NewReader(cert))
	for {
		p, err := r.Next()
		if err != nil {
			return out
		}
		var buf bytes.Buffer
		if p.Tag != 14 || p.Serialize(&buf) != nil {
			continue
		}
		sub, err := openpgp.ReadSubkey(buf.Bytes())
		if err != nil {
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(sub.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, files.Digest(der))
	}
}

// Two subkeys of a plan never take one slot of a card, also when one is a request and one a birth.
func TestAPlanWithTwoSubkeysInASlotIsRefused(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	w.request("daily", "sign")
	w.cbWant("ssh", "authenticate", "off", "day", cbSerial)
	p, _ := w.mustPlan()
	edit := func(capability string) error {
		var d map[string]any
		dec := json.NewDecoder(bytes.NewReader(p.JSON))
		dec.UseNumber()
		if err := dec.Decode(&d); err != nil {
			t.Fatal(err)
		}
		s := d["bindings"].(map[string]any)["subkeys"].([]any)[0].(map[string]any)
		// as a request from a card is written
		s["store"], s["card"], s["capability"], s["firmware"], s["touch"] = "openpgp-card", "day", capability, "5.8.0", "off"
		d["wanted"] = slices.DeleteFunc(d["wanted"].([]any), func(x any) bool { return x.(map[string]any)["path"] == "want/cards/day-daily.yaml" })
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		b, err := canonjson.Canonicalize(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ceremony.ReadPlanOut(b)
		return err
	}
	if err := edit("sign"); err != nil {
		t.Fatalf("the control, each subkey in its own slot: %v", err)
	}
	if err := edit("authenticate"); err == nil || !strings.Contains(err.Error(), "two subkeys take one slot") {
		t.Errorf("two subkeys in one slot: %v", err)
	}
}

// apply --plan-only saves the plan of a birth. A program that was given no way to reach a card runs it neither direct nor saved, and fails before it asks or
// writes anything.
func TestAProgramThatReachesNoCardPlansAKeyOfACardAndDoesNotRunIt(t *testing.T) {
	t.Parallel()
	w := cbTwo(t)
	before := qwSnapshot(t, w.root)
	out := w.cli("", "apply", "--key-dir", w.keyDir())
	if out.code != cli.ExitFailure || !strings.Contains(out.stderr, "cannot reach a smart card") || strings.Contains(strings.ToLower(out.stderr), "passphrase") {
		t.Fatalf("apply: %d %s", out.code, out.stderr)
	}
	if got := qwSnapshot(t, w.root); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Error("apply wrote something")
	}
	out = w.cli("", "apply", "--plan-only")
	if out.code != cgOK || strings.Contains(out.stderr, "cannot run") || !strings.Contains(out.stderr, "subkey 1: a new key that the card day makes") {
		t.Fatalf("plan-only: %d %s %s", out.code, out.stdout, out.stderr)
	}
	path, _, ok := strings.Cut(strings.TrimPrefix(out.stdout, "plan "), "\n")
	if !ok {
		t.Fatalf("no path: %q", out.stdout)
	}
	before = qwSnapshot(t, w.root)
	out = w.cli("", "apply", path, "--key-dir", w.keyDir())
	if out.code != cli.ExitFailure || !strings.Contains(out.stderr, "cannot reach a smart card") {
		t.Fatalf("apply PLAN: %d %s", out.code, out.stderr)
	}
	if got := qwSnapshot(t, w.root); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Error("apply PLAN wrote something")
	}

	// the engine refuses it too, also for a caller that is not the command
	p, found := w.mustPlan()
	_, err := w.run(p, found)
	if err == nil || !strings.Contains(err.Error(), "there is no way to open the card or to ask for its user PIN") || w.asks != 0 || w.opens != 0 {
		t.Errorf("the run: %v, %d passphrases, %d stores", err, w.asks, w.opens)
	}
}

// The reader of a stored plan refuses each member that is changed to something that the plan of a birth does not hold.
func TestAnEditedPlanOfABirthIsRefused(t *testing.T) {
	t.Parallel()
	w := cbTwo(t)
	stopped := cbStopped(w, cbLine("openpgp-sign", "signature", strings.Repeat("ab", 32)))
	w.now = w.now.Add(3600e9)
	p, _ := w.mustPlan()
	if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
		t.Fatal(err)
	}
	type m = map[string]any
	at := func(d m, key string, i int) m { return d[key].([]any)[i].(m) }
	birth := func(d m, i int) m { return at(d, "births", i) }
	sig := func(d m, i int) m { return at(d, "signatures", i) }
	bindings := func(d m) m { return d["bindings"].(m) }
	drop := func(d m, key string, i int) {
		list := d[key].([]any)
		d[key] = slices.Delete(list, i, i+1)
	}
	encode := func(edit func(d m)) []byte {
		var d m
		dec := json.NewDecoder(bytes.NewReader(p.JSON))
		dec.UseNumber()
		if err := dec.Decode(&d); err != nil {
			t.Fatal(err)
		}
		edit(d)
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		b, err := canonjson.Canonicalize(raw)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// each case below differs from the plan in its edit only
	if !bytes.Equal(encode(func(m) {}), p.JSON) {
		t.Fatal("the plan is not written back as it was read")
	}
	for name, edit := range map[string]func(d m){
		"an unknown store":                func(d m) { birth(d, 0)["store"] = "vault" },
		"the store of a file":             func(d m) { birth(d, 0)["store"] = "software"; at(bindings(d), "subkeys", 0)["store"] = "software" },
		"a fixed touch":                   func(d m) { birth(d, 0)["touch"] = "fixed" },
		"another count of touches":        func(d m) { d["touches"] = 2 },
		"a place of another card":         func(d m) { birth(d, 0)["place"] = "99/signature" },
		"two cards":                       func(d m) { at(bindings(d), "subkeys", 1)["card"] = "spare" },
		"a serial with a zero before it":  func(d m) { bindings(d)["card_serial"] = "0" + cbSerial },
		"no card serial":                  func(d m) { delete(bindings(d), "card_serial") },
		"the slot of the other key":       func(d m) { birth(d, 0)["place"] = cbSerial + "/authentication" },
		"two births in one slot":          func(d m) { d["births"] = []any{birth(d, 0), birth(d, 0)} },
		"another purpose":                 func(d m) { birth(d, 0)["purpose"] = "openpgp-encrypt" },
		"another label":                   func(d m) { birth(d, 0)["label"] = "B" },
		"another algorithm":               func(d m) { birth(d, 0)["algorithm"] = "RSA 4096" },
		"another creation time":           func(d m) { birth(d, 0)["creation_time"] = "2020-01-01T00:00:00Z" },
		"a subkey made before":            func(d m) { at(bindings(d), "subkeys", 0)["created"] = "2020-01-01T00:00:00Z" },
		"a birth too few":                 func(d m) { drop(d, "births", 1) },
		"no back signature":               func(d m) { drop(d, "signatures", 0) },
		"a back signature with a key":     func(d m) { sig(d, 0)["key"] = bindings(d)["fingerprint"] },
		"a back signature not derived":    func(d m) { delete(sig(d, 0), "derived") },
		"a binding not derived":           func(d m) { delete(sig(d, 2), "derived") },
		"a binding with a digest":         func(d m) { sig(d, 2)["tbs_sha256"] = strings.Repeat("a", 64) },
		"the request files are not named": func(d m) { bindings(d)["writes"] = bindings(d)["writes"].([]any)[4:] },
		"no card file": func(d m) {
			d["wanted"] = slices.DeleteFunc(d["wanted"].([]any), func(x any) bool { return x.(m)["path"] == "want/cards/day.yaml" })
		},
		"a bad digest of an old key": func(d m) { at(birth(d, 0), "destroys", 0)["public_key_sha256"] = "ab" },
		"a bad ceremony of an old key": func(d m) {
			at(birth(d, 0), "destroys", 0)["ceremony"] = "yesterday"
		},
		"an attempt twice": func(d m) { birth(d, 1)["unjournaled"] = []any{stopped, stopped} },
		"no card serial and no serial in the places": func(d m) {
			delete(bindings(d), "card_serial")
			birth(d, 0)["place"], birth(d, 1)["place"] = "/signature", "/authentication"
		},
	} {
		if _, err := ceremony.ReadPlanOut(encode(edit)); err == nil {
			t.Errorf("%s: the reader takes the plan", name)
		}
	}
}

// A saved plan of a birth is bound to the wanted files of the card: a plan made again from another serial differs.
func TestThePlanOfABirthHasTheSameBytesWhenMadeAgain(t *testing.T) {
	t.Parallel()
	w := cbTwo(t)
	p, found := w.mustPlan()
	q, err := ceremony.MakeBindingPlan(context.Background(), found, ceremony.ChangeInputs{}, w.env(""))
	if err != nil || !bytes.Equal(p.JSON, q.JSON) {
		t.Errorf("made again: %v", err)
	}
}
