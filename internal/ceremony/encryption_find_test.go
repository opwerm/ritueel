package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the plan of the make of an encryption key. The names start with mk.

const (
	mkObject  = "openpgp/encryption"
	mkLeftKey = "a change of the user IDs, of the end or of the revocation reasons of the key is built by a later version of ritueel"
	mkLeftEnd = "the key ends after valid_until of the root file, and an earlier end is built by a later version of ritueel; write the day that the key ends into the root file"
	mkLater   = "the encryption key is made when no card set-up and no subkey is due: run apply again after this one"
	mkOld     = "an encryption subkey is built by a later version of ritueel"
)

// mkWant writes the root file so that it asks for an encryption key of the generation; 0 writes encryption: false.
func (w *cgW) mkWant(gen int) {
	w.t.Helper()
	var keep []string
	for _, line := range strings.SplitAfter(string(w.read("want/roots/openpgp.yaml")), "\n") {
		if !strings.HasPrefix(line, "encryption") {
			keep = append(keep, line)
		}
	}
	member := "encryption: false\n"
	if gen > 0 {
		member = fmt.Sprintf("encryption: true\nencryption_generation: %d\n", gen)
	}
	w.write("want/roots/openpgp.yaml", strings.Join(keep, "")+member)
}

// mkNew is an adopted bundle that asks for an encryption key.
func mkNew(t *testing.T) *cgW {
	t.Helper()
	ceremony.PlanEncryptionKeys(t, true)
	w := cgNew(t)
	w.mkWant(1)
	return w
}

func (w *cgW) mkPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found := w.suFind()
	p, err := ceremony.MakeEncryptionPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v (applies %v)", err, found.Applies)
	}
	return p, found
}

// mkStopped writes the history of a make that stopped after it sealed its backup, and of the close of it: the plan of base, under a folder of its own.
func (w *cgW) mkStopped(base *ceremony.PlanOut, content string) files.FileRef {
	w.t.Helper()
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	plan, err := files.ReadPlan(base.JSON)
	if err != nil {
		w.t.Fatal(err)
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	plan.Ceremony, plan.LastRecordSHA256 = folder, insp.State.End
	planBytes, err := plan.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes), Root: plan.Root.Label}).Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	digest := files.Digest([]byte(content))
	ref := files.FileRef{Path: files.EncryptionKeyPath(strings.Repeat("ab", 20), digest), SHA256: digest}
	w.write("history/"+folder+"/plan.json", string(planBytes))
	w.write("history/"+folder+"/attempt.json", string(attempt))
	w.write(ref.Path, content)
	w.now = w.now.Add(time.Minute)
	closing := w.now.UTC().Format("20060102T150405Z") + "-close"
	transcript := "transcript of " + closing + "\n"
	rec := &files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: insp.State.End,
		Artifacts: []files.FileRef{ref}, Closes: &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"},
		TranscriptSHA256: files.Digest([]byte(transcript))}
	out, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+closing+"/transcript.txt", transcript)
	w.write("history/"+closing+"/record.json", string(out))
	w.clean("the history of the stopped make")
	w.now = w.now.Add(time.Minute)
	return ref
}

func mkApplies(t testing.TB, found *ceremony.Found) {
	t.Helper()
	want := []ceremony.Change{{Change: "make-encryption-key", Object: mkObject}}
	if !found.MakesEncryptionKey() || found.Binds() || found.SetsUp() || found.MakesKeys() || !slices.Equal(found.Applies, want) {
		t.Errorf("applies %v, want the make of the encryption key", found.Applies)
	}
	if reason := suLeft(found, mkObject); reason != "" {
		t.Errorf("what is applied is left out too: %q", reason)
	}
}

func TestEncryptionKeyIsPlannedWhenTheSwitchIsOn(t *testing.T) {
	w := mkNew(t)
	ceremony.PlanEncryptionKeys(t, false)
	if found := w.suFind(); !found.Nothing() || found.MakesEncryptionKey() || suLeft(found, mkObject) != mkOld {
		t.Errorf("switch off: applies %v, leaves out %v", found.Applies, found.LeavesOut)
	}
	ceremony.PlanEncryptionKeys(t, true)
	mkApplies(t, w.suFind())
	w.mkWant(0)
	if found := w.suFind(); !found.Nothing() || suLeft(found, mkObject) != "" {
		t.Errorf("encryption: false: applies %v, leaves out %v", found.Applies, found.LeavesOut)
	}
}

func TestEncryptionKeyComesAfterSetUpsAndSubkeys(t *testing.T) {
	t.Run("a subkey", func(t *testing.T) {
		w := mkNew(t)
		w.request("work", "sign")
		p, found := w.mustPlan()
		if !found.Binds() || found.MakesEncryptionKey() || suLeft(found, mkObject) != mkLater {
			t.Errorf("applies %v, leaves out %v", found.Applies, found.LeavesOut)
		}
		cbHas(t, p, "leaves out "+mkObject+": "+mkLater)
	})
	t.Run("a card set-up", func(t *testing.T) {
		w := mkNew(t)
		w.asNew = true
		w.suCard("daily", suSerial, "")
		p, found := w.suPlan()
		suApplies(t, found, "daily")
		if found.MakesEncryptionKey() || suLeft(found, mkObject) != mkLater {
			t.Errorf("leaves out %v", found.LeavesOut)
		}
		cbHas(t, p, "leaves out "+mkObject+": "+mkLater)
	})
	t.Run("a card that is set up", func(t *testing.T) {
		w := mkNew(t)
		w.suCard("daily", suSerial, "")
		w.suRecord("daily", suSerial, 1, false)
		mkApplies(t, w.suFind())
	})
}

func TestEncryptionKeyPlanOfANewKey(t *testing.T) {
	w := mkNew(t)
	w.mkWant(2)
	p, found := w.mkPlan()
	mkApplies(t, found)
	k, st := p.EncryptionKey, w.state()
	end := w.now.AddDate(0, 13, 0).UTC().Format(time.RFC3339)
	now := w.now.UTC().Format(time.RFC3339)
	set := fmt.Sprintf("trust/%d-*/%s", *p.Plan.TrustSequence, st.Fingerprint)
	writes := []string{"sealed/encryption/*.age", set + ".asc", set + ".pgp"}
	if k == nil || k.Generation != 2 || k.Label != st.Label || k.Fingerprint != st.Fingerprint || k.CertificateSHA256 != st.CertificateSHA256 ||
		k.Algorithm != "ECDH Curve25519" || k.KDF != "SHA-256 AES-128" || k.Created != now || k.Ends != end || k.Extension != nil || k.Finishes != nil ||
		!slices.Equal(k.Writes, writes) {
		t.Fatalf("encryption_key %+v", k)
	}
	want := ceremony.BindSignature{N: 1, Kind: "subkey-binding", Subject: st.Label, Key: st.Fingerprint, SigType: 0x18, NotBefore: now, NotAfter: end, Derived: true}
	if len(p.BindSignatures) != 1 || p.BindSignatures[0] != want || p.Plan.Root == nil || !p.MakesEncryptionKey() || p.Binds() || !p.ChangesKey() || p.MakesKeys() || p.SetsUp() {
		t.Errorf("signatures %+v", p.BindSignatures)
	}
	cbHas(t, p,
		"the new subkey ends "+end,
		"this ceremony does not change the end of the adopted key",
		"unlike a key that a card makes, this key can be copied: it is made in this program",
		"no card holds this key yet",
		"until a later apply has put it on a card, mail to it opens only with the backup",
		"do not import or publish the new certificate before that",
		"after the end date nobody can encrypt to this key; old mail stays readable",
		"ritueel apply --key-dir DIR renews this key with your key file when that is due, from 4 months before its end",
		"a passphrase of its own locks the backup: you type it twice, at the terminal",
		"do not use the one of your key file",
		"write it down, apart from the bundle: without it this key never reaches a card",
		"senders use the newest encryption subkey of your certificate",
		"an encryption subkey that the key already had stays, and its secret stays where it is",
		"writes sealed/encryption/*.age",
		"leaves out: nothing",
		"plan digest "+p.SHA256)
	for _, l := range p.Words() {
		if !pfPrintable(l) {
			t.Errorf("line %q", l)
		}
	}
}

func TestEncryptionKeyOfAStoppedMakeIsFinished(t *testing.T) {
	w := mkNew(t)
	first, _ := w.mkPlan()
	ref := w.mkStopped(first, "backup one\n")
	p, found := w.mkPlan()
	mkApplies(t, found)
	k := p.EncryptionKey
	if k.Finishes == nil || *k.Finishes != ref || k.Created != first.EncryptionKey.Created || k.Ends != w.now.AddDate(0, 13, 0).UTC().Format(time.RFC3339) {
		t.Fatalf("encryption_key %+v, want to finish %+v", k, ref)
	}
	if slices.Contains(k.Writes, "sealed/encryption/*.age") || len(k.Writes) != 2 {
		t.Errorf("writes %v", k.Writes)
	}
	cbHas(t, p,
		"its backup is the file "+ref.Path+", digest "+ref.SHA256[:8],
		"that file opens with the passphrase that you typed in the stopped run",
		"no card holds this key yet",
		"keep that passphrase written down, apart from the bundle: without it this key never reaches a card",
		"if you no longer have it, raise encryption_generation in the root file: a new key is made",
		"no card has the old one",
		"writes no new backup")
	if strings.Contains(cbWords(p), "twice") {
		t.Errorf("a finishing run types no new passphrase:\n%s", cbWords(p))
	}

	// of two candidates of the wanted generation the newest is finished
	newest := w.mkStopped(first, "backup two\n")
	if p, _ := w.mkPlan(); p.EncryptionKey.Finishes == nil || *p.EncryptionKey.Finishes != newest {
		t.Errorf("finishes %+v, want %+v", p.EncryptionKey.Finishes, newest)
	}
	// a higher generation leaves the candidates and makes a new key
	w.mkWant(2)
	higher, _ := w.mkPlan()
	if higher.EncryptionKey.Finishes != nil || higher.EncryptionKey.Generation != 2 {
		t.Errorf("encryption_key %+v", higher.EncryptionKey)
	}
}

func TestEncryptionKeyGenerationBelowACandidateIsRefused(t *testing.T) {
	w := mkNew(t)
	w.mkWant(2)
	p, _ := w.mkPlan()
	w.mkStopped(p, "backup\n")
	w.mkWant(1)
	// refused too when something else is due first
	for range 2 {
		_, err := w.find()
		var bad *wanted.Error
		if !errors.As(err, &bad) || bad.Path != "want/roots/openpgp.yaml" || !strings.Contains(bad.Msg, "encryption_generation is 1") {
			t.Fatalf("error %v, want a fault of the root file", err)
		}
		w.request("work", "sign")
	}
}

func TestEncryptionKeyWhoseBackupWouldBeTooLargeIsRefused(t *testing.T) {
	w := mkNew(t)
	first, _ := w.mkPlan()
	ceremony.EncryptionBlockNeverFits(t)
	p, err := ceremony.MakeEncryptionPlan(w.suFind(), w.env(""))
	if p != nil {
		t.Error("a plan was returned")
	}
	cgRefused(t, "too large", err, ceremony.ReasonBackupTooLarge)
	// a finishing run seals nothing
	w.mkStopped(first, "backup\n")
	w.mkPlan()
}

func TestEncryptionKeyWithNoRoomInTheCertificateIsRefused(t *testing.T) {
	w := mkNew(t)
	first, _ := w.mkPlan()
	ceremony.EncryptionHasNoRoom(t)
	refuse := func(what string) {
		t.Helper()
		p, err := ceremony.MakeEncryptionPlan(w.suFind(), w.env(""))
		if p != nil {
			t.Errorf("%s: a plan was returned", what)
		}
		cgRefused(t, what, err, ceremony.ReasonBindingRefused)
	}
	refuse("a new key")
	// a finishing run binds the subkey again, so it needs the room too
	w.mkStopped(first, "backup\n")
	refuse("a finish")
}

func TestEncryptionKeyOfAKeyThatEndsFirstExtendsIt(t *testing.T) {
	w := mkNew(t)
	w.now = cxBefore
	p, _ := w.mkPlan()
	x := p.EncryptionKey.Extension
	if x == nil || len(x.UserIDs) == 0 || len(p.BindSignatures) < len(x.UserIDs)+1 {
		t.Fatalf("extension %+v, signatures %+v", x, p.BindSignatures)
	}
	last := p.BindSignatures[len(p.BindSignatures)-1]
	if last.Kind != "subkey-binding" || last.N != int64(len(p.BindSignatures)) || x.End < p.EncryptionKey.Ends {
		t.Errorf("end %s, the last signature %+v", x.End, last)
	}
	// the key then ends after the day of the root file, which the plan says
	cbHas(t, p, "the adopted key ends before that: this ceremony extends the key first, and it then ends "+x.End, "leaves out openpgp/key: "+mkLeftEnd)
}

// A later end of the root file is not built. The make is planned all the same, and the change of the key is left out.
func TestEncryptionKeyIsPlannedBesideAChangeThatIsNotBuilt(t *testing.T) {
	w := mkNew(t)
	w.validUntil("2029-11-27")
	p, found := w.mkPlan()
	mkApplies(t, found)
	cbHas(t, p, "leaves out openpgp/key: "+mkLeftKey)
}

func TestEncryptionKeyOfACandidateOfTheFutureIsRefused(t *testing.T) {
	w := mkNew(t)
	first, _ := w.mkPlan()
	later := *first
	later.JSON = bytes.Replace(first.JSON, []byte(`"created":"`+first.EncryptionKey.Created+`"`), []byte(`"created":"2028-01-01T00:00:00Z"`), 1)
	later.JSON = bytes.Replace(later.JSON, []byte(`"ends":"`+first.EncryptionKey.Ends+`"`), []byte(`"ends":"2029-02-01T00:00:00Z"`), 1)
	if bytes.Equal(later.JSON, first.JSON) {
		t.Fatal("the plan was not changed")
	}
	w.mkStopped(&later, "backup\n")
	p, err := ceremony.MakeEncryptionPlan(w.suFind(), w.env(""))
	if p != nil {
		t.Error("a plan was returned")
	}
	cgRefused(t, "a key of the future", err, ceremony.ReasonTimeBeforeKey)
}

func TestEncryptionKeySavedPlan(t *testing.T) {
	w := mkNew(t)
	p, found := w.mkPlan()
	w.save(p, found)
	read, err := ceremony.ReadSavedPlan(w.fs(), "history/"+p.Name+"/plan.json")
	if err != nil || read.SHA256 != p.SHA256 || !read.MakesEncryptionKey() || !slices.Equal(read.Words(), p.Words()) {
		t.Fatalf("read back: %v", err)
	}
	wr, err := fsx.Open(w.dir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wr.Close() }()
	now := func() time.Time { return w.now.Add(time.Minute) }
	again, err := ceremony.PlanEncryptionAgain(wr, read, found.Wanted, now)
	if err != nil || !bytes.Equal(again, p.JSON) {
		t.Errorf("made again: %v\n%s\n%s", err, again, p.JSON)
	}
	// no run of a make is built: a direct one and a saved one write and ask nothing
	for name, f := range map[string]*ceremony.Found{"direct": found, "saved": nil} {
		done, err := w.run(p, f)
		if done != nil || !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "the make of an encryption key is planned and cannot run yet") {
			t.Errorf("%s: %+v, %v", name, done, err)
		}
		if w.console.Len() != 0 || w.asks != 0 || w.exists("history/"+p.Name+"/attempt.json") || w.exists("sealed/encryption") {
			t.Errorf("%s: something was shown, asked or written: %s", name, w.console.String())
		}
	}
	w.mkWant(2)
	_, err = ceremony.PlanEncryptionAgain(wr, read, found.Wanted, now)
	cgRefused(t, "another generation", err, ceremony.ReasonWantedChanged)
}

func TestEncryptionKeyChangedPlanIsRefused(t *testing.T) {
	w := mkNew(t)
	// a request with no delegation is left out, so that leaves_out has an entry to change
	w.write("requests/other/other.proof.json", "{}")
	plan, _ := w.mkPlan()
	key := func(m map[string]any) map[string]any { return m["encryption_key"].(map[string]any) }
	entry := func(m map[string]any) map[string]any { return m["leaves_out"].([]any)[0].(map[string]any) }
	for name, edit := range map[string]func(m map[string]any){
		"nothing":             func(map[string]any) {},
		"the encryption left": func(m map[string]any) { entry(m)["object"], entry(m)["reason"] = mkObject, mkLater },
		"another reason":      func(m map[string]any) { entry(m)["reason"] = "no reason" },
		"a later end":         func(m map[string]any) { key(m)["ends"] = "2040-01-01T00:00:00Z" },
		"another created":     func(m map[string]any) { key(m)["created"] = "2020-01-01T00:00:00Z" },
		"no backup written":   func(m map[string]any) { key(m)["writes"] = key(m)["writes"].([]any)[1:] },
		"another subject":     func(m map[string]any) { m["signatures"].([]any)[0].(map[string]any)["subject"] = "B" },
		"another object":      func(m map[string]any) { m["applies"].([]any)[0].(map[string]any)["object"] = "x509/encryption" },
		"no root file":        func(m map[string]any) { m["wanted"] = m["wanted"].([]any)[:1] },
		"a member too many":   func(m map[string]any) { m["inputs"] = []any{} },
		"no last record":      func(m map[string]any) { delete(m, "last_record_sha256") },
		"another store":       func(m map[string]any) { m["root"].(map[string]any)["store"] = "kms" },
	} {
		var m map[string]any
		if err := strictjson.Unmarshal(plan.JSON, &m, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
			t.Fatal(err)
		}
		edit(m)
		b, err := canonjson.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ceremony.ReadPlanOut(b); (err == nil) != (name == "nothing") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEncryptionKeyChangedPlanOfAFinishIsRefused(t *testing.T) {
	w := mkNew(t)
	w.write("requests/a/a.proof.json", "{}")
	w.write("requests/b/b.proof.json", "{}")
	first, _ := w.mkPlan()
	w.mkStopped(first, "backup\n")
	plan, _ := w.mkPlan()
	key := func(m map[string]any) map[string]any { return m["encryption_key"].(map[string]any) }
	for name, edit := range map[string]func(m map[string]any){
		"nothing": func(map[string]any) {},
		"a digest that the name does not fit": func(m map[string]any) {
			key(m)["finishes"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
		},
		"no finishes": func(m map[string]any) { delete(key(m), "finishes") },
		"a new backup too": func(m map[string]any) {
			key(m)["writes"] = append([]any{"sealed/encryption/*.age"}, key(m)["writes"].([]any)...)
		},
		"a later key than the plan": func(m map[string]any) { key(m)["created"] = "2035-01-01T00:00:00Z" },
		"leaves_out in another order": func(m map[string]any) {
			l := m["leaves_out"].([]any)
			l[0], l[1] = l[1], l[0]
		},
	} {
		var m map[string]any
		if err := strictjson.Unmarshal(plan.JSON, &m, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
			t.Fatal(err)
		}
		edit(m)
		b, err := canonjson.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ceremony.ReadPlanOut(b); (err == nil) != (name == "nothing") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
