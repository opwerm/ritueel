package ceremony_test

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// aoWithUsers is the file set of an adoption with the further user IDs of want/openpgp.yaml.
func aoWithUsers(fp, users string) map[string]string {
	f := aoFiles(fp)
	f["want/openpgp.yaml"] = "version: 1\nuser_ids:\n" + users
	return f
}

func TestThePlanOfAKeyWithOnlyThePersonsUserID(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	if !p.Adopts() || p.Name != "20261126T120000Z-apply" || p.RootName != "openpgp" || len(p.Births) != 0 || len(p.Signatures) != 0 {
		t.Fatalf("plan: %+v", p)
	}
	a := p.Adoption
	if a.Label != "A" || a.Fingerprint != k.Fingerprint || a.Created != "2023-11-14T22:13:20Z" || a.Algorithm != "ECDSA P-384" || a.SecretProtected {
		t.Errorf("adoption head: %+v", a)
	}
	if a.ValidUntil != "2029-11-26T00:00:00Z" || a.EndBefore != "never" || !a.EndSourcesAgree || a.DirectKey {
		t.Errorf("the end: %+v", a)
	}
	wantID := ceremony.AdoptUserID{Text: aoPerson, SHA256: ceremonyDigest(aoPerson), Action: "keep", Named: true, Primary: true, WasPrimary: true, End: "never"}
	if len(a.UserIDs) != 1 || a.UserIDs[0] != wantID {
		t.Errorf("user IDs: %+v, want %+v", a.UserIDs, wantID)
	}
	if len(a.Subkeys) != 2 || a.Counts != (ceremony.AdoptCounts{}) {
		t.Errorf("subkeys %+v, counts %+v", a.Subkeys, a.Counts)
	}
	// The signatures: the self-signature of the one user ID, then the two key revocations.
	kinds := []string{"primary-self-signature", "primary-revocation", "primary-revocation"}
	subjects := []string{"A/user-id-1", "A", "A"}
	reasons := []string{"", "compromised", "superseded"}
	if len(p.AdoptSignatures) != 3 {
		t.Fatalf("signatures: %+v", p.AdoptSignatures)
	}
	for i, s := range p.AdoptSignatures {
		if s.N != int64(i+1) || s.Kind != kinds[i] || s.Subject != subjects[i] || s.Reason != reasons[i] || s.Key != k.Fingerprint || len(s.TBSSHA256) != 64 {
			t.Errorf("signature %d: %+v", i+1, s)
		}
	}
	c := p.AdoptSignatures[0].Content
	if c == nil || !c.Primary || c.End != a.ValidUntil || !c.FlagsWritten || c.KeyFlags != 3 || c.Template != 0 || c.SourceWeak {
		t.Errorf("content of the self-signature: %+v", c)
	}
	// What is shown for each signature is what the foundation plans: the digests are its own.
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	foundation, err := openpgp.PlanAdoption(fk, openpgp.AdoptionParams{
		CeremonyTime: aoClock, ExpiresAt: aoUntilTime(), PrimaryUserID: aoPerson,
		Reasons: []openpgp.Reason{openpgp.Compromised, openpgp.Superseded},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range foundation.Signatures {
		if got := hex.EncodeToString(s.TBSSHA256[:]); got != p.AdoptSignatures[i].TBSSHA256 {
			t.Errorf("signature %d signs %s in the plan and %s in the foundation", i+1, p.AdoptSignatures[i].TBSSHA256, got)
		}
	}
	if len(p.LeavesOut) != 0 || len(p.Wanted) != 2 {
		t.Errorf("leaves out %+v, wanted %+v", p.LeavesOut, p.Wanted)
	}
}

func TestThePlanOfAKeyWithAnAddedAndARetiredUserID(t *testing.T) {
	// The key has the person's own user ID and an old one; the wanted files add a further one and retire the old.
	old := exporttest.Identity{Name: "Old Name", Email: "old@example.org"}
	k := exporttest.Make(t, aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}, old))
	files := aoWithUsers(k.Fingerprint, "  - {name: Newer Name, address: newer@example.org}\n  - {name: Old Name, address: old@example.org, retire: true}\n")
	p := aoPlan(t, files, k.File)
	a := p.Adoption
	if len(a.UserIDs) != 3 {
		t.Fatalf("user IDs: %+v", a.UserIDs)
	}
	// Kept and retired in the order of the key, then the new one.
	got := make([]string, len(a.UserIDs))
	for i, u := range a.UserIDs {
		got[i] = u.Action + ":" + u.Text
	}
	want := []string{"retire:Old Name <old@example.org>", "keep:" + aoPerson, "add:Newer Name <newer@example.org>"}
	if !slices.Equal(got, want) {
		// The order of the key is the order of the texts: "Old" comes before "Quokka".
		t.Fatalf("user IDs: %v, want %v", got, want)
	}
	if !a.UserIDs[1].Primary || a.UserIDs[0].Primary || a.UserIDs[2].Primary {
		t.Errorf("the primary: %+v", a.UserIDs)
	}
	// Self-signature of the kept (2), of the added (3, from the template 2), the revocation of the retired (1), then two reasons.
	type sig struct {
		kind, subject string
		template      int64
	}
	var sigs []sig
	for _, s := range p.AdoptSignatures {
		var tpl int64
		if s.Content != nil {
			tpl = s.Content.Template
		}
		sigs = append(sigs, sig{s.Kind, s.Subject, tpl})
	}
	wantSigs := []sig{{"primary-self-signature", "A/user-id-2", 0}, {"primary-self-signature", "A/user-id-3", 2}, {"user-id-revocation", "A/user-id-1", 0}, {"primary-revocation", "A", 0}, {"primary-revocation", "A", 0}}
	if !slices.Equal(sigs, wantSigs) {
		t.Errorf("signatures %v, want %v", sigs, wantSigs)
	}
	if p.AdoptSignatures[2].Reason != "no-longer-valid" || p.AdoptSignatures[2].SigType != 0x30 || p.AdoptSignatures[2].Content != nil {
		t.Errorf("the revocation of the user ID: %+v", p.AdoptSignatures[2])
	}
	if len(p.Wanted) != 3 || p.Wanted[1].Path != "want/openpgp.yaml" {
		t.Errorf("wanted: %+v", p.Wanted)
	}
	words := strings.Join(p.Words(), "\n")
	for _, w := range []string{"retired: a revocation says that it is no longer valid", "new: added to the key and signed", "a new user ID takes its key flags and its preferences from user ID 2"} {
		if !strings.Contains(words, w) {
			t.Errorf("the words lack %q", w)
		}
	}
}

func TestThePlanOfAKeyThatDoesNotHaveThePersonsUserIDAddsItAsThePrimaryOne(t *testing.T) {
	k := exporttest.Make(t, aoSpec(exporttest.Identity{Name: "Old Name", Email: "old@example.org"}))
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	a := p.Adoption
	if len(a.UserIDs) != 2 || a.UserIDs[0].Action != "keep" || a.UserIDs[0].Named || a.UserIDs[0].Primary || a.UserIDs[1].Action != "add" || !a.UserIDs[1].Primary || a.UserIDs[1].Text != aoPerson {
		t.Fatalf("user IDs: %+v", a.UserIDs)
	}
	// The one kept user ID is the template, and the words say that it is not in the wanted files.
	if c := p.AdoptSignatures[1].Content; p.AdoptSignatures[1].Subject != "A/user-id-2" || c == nil || c.Template != 1 || !c.Primary {
		t.Errorf("the new user ID: %+v", p.AdoptSignatures[1])
	}
	if !strings.Contains(strings.Join(p.Words(), "\n"), "not in the wanted files, kept and signed again") {
		t.Error("the words do not say that a user ID is not in the wanted files")
	}
}

func TestThePlanTakesTheTemplateWhenKeptUserIDsAgreeAndRefusesWhenTheyDiffer(t *testing.T) {
	a := exporttest.Identity{Name: "Alpha One", Email: "alpha@example.org"}
	b := exporttest.Identity{Name: "Beta Two", Email: "beta@example.org"}
	agree := exporttest.Make(t, aoSpec(a, b))
	p := aoPlan(t, aoFiles(agree.Fingerprint), agree.File)
	// The primary is new, the kept user IDs agree, so the first of them is the template, and the plan shows it.
	if c := p.AdoptSignatures[2].Content; p.AdoptSignatures[2].Subject != "A/user-id-3" || c == nil || c.Template != 1 {
		t.Errorf("the new user ID: %+v", p.AdoptSignatures[2])
	}
	b.Encrypt = true
	differ := exporttest.Make(t, aoSpec(a, b))
	_, err := ceremony.MakeAdoptionPlan(aoMustFind(t, aoFiles(differ.Fingerprint)), differ.File, aoClockEnv())
	aoWantRefusal(t, err, "template-ambiguous", "user ID 2 (digest "+ceremonyDigest(b.Text())[:8]+")", "make them agree in your own OpenPGP program")
	if strings.Contains(err.Error(), "Beta") || strings.Contains(err.Error(), "beta@") {
		t.Errorf("the refusal shows a user ID: %v", err)
	}
	// With the person's user ID on the key the template is not needed: the user IDs that differ are kept as they are.
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	with := exporttest.Make(t, aoSpec(a, b, person))
	if _, err := ceremony.MakeAdoptionPlan(aoMustFind(t, aoFiles(with.Fingerprint)), with.File, aoClockEnv()); err != nil {
		t.Errorf("the person has a user ID on the key: %v", err)
	}
}

func TestThePlanListsAWeakUserIDAndAnEndThatIsPast(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	weak := exporttest.Identity{Name: "Weak One", Email: "weak@example.org", Weak: true}
	spec := aoSpec(person, weak)
	spec.EndsAfter = 24 * 30 * 24 * 60 * 60 * 1e9 // 720 days from 2023: expired before the ceremony
	k := exporttest.Make(t, spec)
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	if u := p.Adoption.UserIDs[1]; !u.Weak || u.Text != "Weak One <weak@example.org>" || p.Adoption.UserIDs[0].Weak {
		t.Errorf("user IDs: %+v", p.Adoption.UserIDs)
	}
	words := strings.Join(p.Words(), "\n")
	for _, w := range []string{
		"user ID 2: its newest signature is made with SHA-1 only, a weak hash",
		"your confirmation of this plan is your confirmation of that",
		"the key ended on 2025-11-03T22:13:20Z, so it is expired today; this plan gives it a new end",
	} {
		if !strings.Contains(words, w) {
			t.Errorf("the words lack %q:\n%s", w, words)
		}
	}
}

func TestThePlanShowsAUserIDOutsideASCIIEscapedBesideItsDigest(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	odd := exporttest.Identity{Name: "Zo\u00eb Other", Email: "zoe@example.org"}
	k := exporttest.Make(t, aoSpec(person, odd))
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	var u ceremony.AdoptUserID
	for _, x := range p.Adoption.UserIDs {
		if x.Text == "" {
			u = x
		}
	}
	if u.Escaped != `Zo\u00eb\x20Other\x20<zoe@example.org>` || u.SHA256 != ceremonyDigest(odd.Text()) {
		t.Errorf("the user ID outside ASCII: %+v", u)
	}
	for _, l := range p.Words() {
		if !pfPrintable(l) {
			t.Errorf("a line of the words is not printable ASCII: %+q", l)
		}
		if strings.Contains(l, "zoe@example.org") && !strings.Contains(l, `Zo\u00eb\x20Other\x20<zoe@example.org> (shown escaped: it is not plain text), digest `+u.SHA256[:8]) {
			t.Errorf("the line: %s", l)
		}
	}
}

func TestThePlanWordsSayWhatIsNotDoneAndTheLimit(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	words := p.Words()
	text := strings.Join(words, "\n")
	for _, w := range []string{
		"fingerprint " + groupedFP(k.Fingerprint),
		"the primary user ID is user ID 1",
		"the new end of the key is 2029-11-26T00:00:00Z",
		"revocations of the whole key, made now and stored by ritueel in the key directory, never published: compromised, superseded",
		"the key has 2 subkeys in its certificate; they are shown and not changed",
		"not done: no subkey is made, changed or signed for, and no encryption subkey is made",
		"not done: nothing is published and nothing is sent to a key server",
		"keep the original there until you have tried a restore",
		"Run this only on the offline system",
		"ritueel cannot check which machine this is",
		"leaves out: nothing",
		"plan digest " + p.SHA256,
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q", w)
		}
	}
	if words[len(words)-1] != "plan digest "+p.SHA256 {
		t.Errorf("the last line: %q", words[len(words)-1])
	}
	// The path or the name of the export is nowhere, and only its digest is.
	if !strings.Contains(text, "has the digest "+p.Adoption.ExportSHA256[:8]) {
		t.Error("the words do not show the digest of the export")
	}
}

func TestThePlanLeavesOutWhatItDoesNotBuildAndTheWordsSayWhy(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	files := aoFiles(k.Fingerprint)
	files["want/roots/openpgp.yaml"] = strings.Replace(files["want/roots/openpgp.yaml"], "encryption: false", "encryption: true", 1)
	files["want/cards/day-ana.yaml"] = pnCard
	files["want/delegations/daily.yaml"] = pnSign
	p := aoPlan(t, files, k.File)
	want := []ceremony.LeftOut{{Object: "delegations/daily", Reason: pnDelegationReason}, {Object: "openpgp/encryption", Reason: pnEncryptionReason}}
	if !slices.Equal(p.LeavesOut, want) {
		t.Fatalf("leaves out: %+v", p.LeavesOut)
	}
	text := strings.Join(p.Words(), "\n")
	for _, w := range []string{"leaves out delegations/daily: the subkeys of a card are made by a later run of apply in this bundle", "leaves out openpgp/encryption: an encryption subkey is made by a later run of apply in this bundle"} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q", w)
		}
	}
}

func TestThePlanDocumentRoundTripsAndIsTheSameForTheSameInput(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	k := exporttest.Make(t, aoSpec(person, exporttest.Identity{Name: "Zo\u00eb Other", Email: "zoe@example.org", Weak: true}, exporttest.Identity{Name: "Old Name", Email: "old@example.org"}))
	files := aoWithUsers(k.Fingerprint, "  - {name: Newer Name, address: newer@example.org}\n  - {name: Old Name, address: old@example.org, retire: true}\n")
	p := aoPlan(t, files, k.File)
	again, err := ceremony.ReadPlanOut(p.JSON)
	if err != nil {
		t.Fatalf("ReadPlanOut: %v", err)
	}
	if !bytes.Equal(again.JSON, p.JSON) || again.SHA256 != p.SHA256 || !slices.Equal(again.Words(), p.Words()) {
		t.Error("a plan that is read is not the plan that was made")
	}
	// The words and the typed values come from the one reading: the strict reader read every member that was written.
	if again.Adoption.Fingerprint != k.Fingerprint || len(again.AdoptSignatures) != len(p.AdoptSignatures) {
		t.Errorf("the reading: %+v", again.Adoption)
	}
	// The same files and the same export make the same plan.
	second := aoPlan(t, files, k.File)
	if !bytes.Equal(second.JSON, p.JSON) {
		t.Error("two plans of one input differ")
	}
}
