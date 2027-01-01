package ceremony

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the plan of a birth of one standby key: D, certified by the published key B and the adopted key A. The names have OneKeyBirth.

const obTime = "2026-11-27T15:00:00Z"

func obKey() files.MainKeyPlan {
	sealed := files.Digest([]byte("sealed"))
	return files.MainKeyPlan{
		Label: "D", Role: string(wanted.RoleStandby), Card: "root-c", Serial: "303", Row: 2, Slot: files.RootCardSlots(2)[1],
		Algorithm: files.MainKeyAlgorithm, PINPolicy: files.MainKeyPINPolicy, TouchPolicy: files.MainKeyTouchPolicy,
		Created: obTime, Expires: "2029-11-27T15:00:00Z", UserIDs: []string{"Quokka <quokka@example.org>"},
		Needs: files.NeedsOfMainKey(), SealedFile: files.FileRef{Path: files.SealedCardPath("root-c", sealed), SHA256: sealed},
		CardSteps: files.StepsOfMainKey(false),
	}
}

// obBirth is the member main_key_birth of one key, without what follows from the rest of it.
func obBirth() *files.MainKeyBirthPlan {
	return &files.MainKeyBirthPlan{
		Adopted: &files.MainKeyAdopted{Label: "A", Fingerprint: strings.Repeat("a", 40)},
		Certifier: &files.MainKeyCertifier{Label: "B", Fingerprint: strings.Repeat("b", 40), Card: "root-a", Serial: "101", Row: 2,
			Slot: files.RootCardSlots(2)[1]},
		Keys:    []files.MainKeyPlan{obKey()},
		Reasons: []string{files.ReasonCompromised, files.ReasonSuperseded},
	}
}

// obDoc is the plan of the birth b, with the signatures, touches, writes and changes that follow from it.
func obDoc(t *testing.T, b *files.MainKeyBirthPlan) *mainKeyPlanDoc {
	t.Helper()
	at, err := planTime(obTime)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := mainKeySignatures(b, at)
	if err != nil {
		t.Fatal(err)
	}
	b.Writes, b.RevocationFiles = mainKeyWrites(b, 2)
	d := &mainKeyPlanDoc{
		Version: files.FormatVersion, Ceremony: ceremonyName(at), Command: files.CommandApply, MadeAt: obTime, CeremonyTime: obTime,
		Ritueel:          &buildinfo.Program{Version: "v0.0.0-test", SHA256: strings.Repeat("cd", 32), OSArch: "linux/amd64"},
		LastRecordSHA256: strings.Repeat("e", 64), BaseSequence: 1, TrustSequence: 2, MainKeyBirth: b, Signatures: sigs,
		Touches: mainKeyTouches(b, sigs),
	}
	paths := []string{wanted.SettingsPath, wanted.RootsDir + "/openpgp.yaml"}
	for _, k := range b.Keys {
		paths = append(paths, wanted.CardsDir+"/"+k.Card+".yaml")
		d.Applies = append(d.Applies, Change{Change: files.ChangeMakeMainKey, Object: "openpgp/" + k.Label})
	}
	if c := b.Certifier; c != nil {
		paths = append(paths, wanted.CardsDir+"/"+c.Card+".yaml")
	}
	slices.Sort(paths)
	for _, p := range slices.Compact(paths) {
		d.Wanted = append(d.Wanted, files.FileRef{Path: p, SHA256: files.Digest([]byte(p))})
	}
	return d
}

func obRead(t *testing.T, d *mainKeyPlanDoc) (*PlanOut, error) {
	t.Helper()
	b, err := canonjson.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return ReadPlanOut(b)
}

func TestAOneKeyBirthPlanIsReadWithItsSignaturesTouchesAndFiles(t *testing.T) {
	for _, adopted := range []bool{true, false} {
		b := obBirth()
		if !adopted {
			b.Adopted = nil // a revoked adopted key certifies nothing
		}
		p, err := obRead(t, obDoc(t, b))
		if err != nil {
			t.Fatalf("adopted %t: %v", adopted, err)
		}
		var sigs []string
		for _, s := range p.MainKeySignatures {
			sigs = append(sigs, s.Kind+" "+s.Subject+" "+s.Key)
		}
		want := []string{
			"primary-self-signature D/user-id-1 D", "primary-revocation D D", "primary-revocation D D",
			"openpgp-vouch D/user-id-1 B",
		}
		writes := []string{
			"roots/D/root.json", "roots/D/attestation/slot-" + b.Keys[0].Slot + ".pem", "roots/D/attestation/card.pem",
			"roots/D/attestation/result.json", "trust/2-*/<fingerprint of D>.pgp", "trust/2-*/<fingerprint of D>.asc",
			"trust/2-*/vouches/openpgp-D-by-B.pgp",
		}
		if adopted {
			want = append(want, "openpgp-vouch D/user-id-1 A")
			writes = append(writes, "trust/2-*/vouches/openpgp-D-by-A.pgp")
		}
		if !slices.Equal(sigs, want) {
			t.Errorf("adopted %t: signatures %q", adopted, sigs)
		}
		// three steps and three signatures on the card of D, one signature on the card of B
		if p.Touches != 7 {
			t.Errorf("adopted %t: %d touches", adopted, p.Touches)
		}
		if !slices.Equal(p.MainKeyBirth.Writes, writes) {
			t.Errorf("adopted %t: writes %q", adopted, p.MainKeyBirth.Writes)
		}
		for name, is := range map[string]bool{
			"vouches/openpgp-D-by-B.pgp": true, "vouches/openpgp-D-by-A.pgp": adopted,
			// B-by-A is of neither side of D, so the run copies it
			"vouches/openpgp-B-by-D.pgp": false, "vouches/openpgp-B-by-A.pgp": true,
		} {
			if got := p.MainKeyBirth.SetFile(name); got != is {
				t.Errorf("adopted %t: SetFile(%s) is %t", adopted, name, got)
			}
		}
		words := strings.Join(p.Words(), "\n")
		if strings.Contains(words, "does not run it") || !strings.Contains(words, p.SHA256) {
			t.Errorf("adopted %t: words %q", adopted, words)
		}
	}
}

func TestAOneKeyBirthPlanIsRefused(t *testing.T) {
	certifier := func(edit func(*files.MainKeyCertifier)) func(*files.MainKeyBirthPlan) {
		return func(b *files.MainKeyBirthPlan) { edit(b.Certifier) }
	}
	key := func(edit func(*files.MainKeyPlan)) func(*files.MainKeyBirthPlan) {
		return func(b *files.MainKeyBirthPlan) { edit(&b.Keys[0]) }
	}
	for name, c := range map[string]struct {
		says string
		edit func(*files.MainKeyBirthPlan)
	}{
		"the label of the certifier":   {"label", key(func(k *files.MainKeyPlan) { k.Label = "B" })},
		"the label of the adopted key": {"label", key(func(k *files.MainKeyPlan) { k.Label = "A" })},
		"the certifier is the adopted key": {"certifier is not another key", certifier(func(c *files.MainKeyCertifier) {
			c.Fingerprint = strings.Repeat("a", 40)
		})},
		"the certifier has the label of the adopted key": {"certifier is not another key", certifier(func(c *files.MainKeyCertifier) { c.Label = "A" })},
		"a certifier of no fingerprint":                  {"certifier is not another key", certifier(func(c *files.MainKeyCertifier) { c.Fingerprint = "ab" })},
		"one card for both": {"keys[1].card", key(func(k *files.MainKeyPlan) {
			k.Card, k.SealedFile.Path = "root-a", files.SealedCardPath("root-a", k.SealedFile.SHA256)
		})},
		"one serial for both":     {"keys[1].serial", key(func(k *files.MainKeyPlan) { k.Serial = "101" })},
		"no card of certifier":    {"certifier is not on a root card", certifier(func(c *files.MainKeyCertifier) { c.Card = "" })},
		"no serial of certifier":  {"certifier is not on a root card", certifier(func(c *files.MainKeyCertifier) { c.Serial = "" })},
		"no row":                  {"certifier has no row", certifier(func(c *files.MainKeyCertifier) { c.Row = 0 })},
		"no slot":                 {"certifier has no row", certifier(func(c *files.MainKeyCertifier) { c.Slot = "" })},
		"the slot of another row": {"certifier has no row", certifier(func(c *files.MainKeyCertifier) { c.Slot = files.RootCardSlots(3)[1] })},
		"the role published":      {"keys[1].role", key(func(k *files.MainKeyPlan) { k.Role = string(wanted.RolePublished) })},
		"an overlap":              {"overlap_until is only", func(b *files.MainKeyBirthPlan) { b.OverlapUntil = "2027-05-26" }},
		"no certifier":            {"certifier", func(b *files.MainKeyBirthPlan) { b.Certifier = nil }},
		"the key of the certifier is left behind": {"left_behind[1]", func(b *files.MainKeyBirthPlan) {
			b.LeftBehind = []files.LeftBehindKey{{Label: "C", Ceremony: "20261126T150000Z-apply", Card: "root-b", Serial: "101", Slot: "83"}}
		}},
	} {
		b := obBirth()
		c.edit(b)
		var d *mainKeyPlanDoc
		if b.Certifier == nil { // nothing follows from one key with no certifier: the rest is of a good plan
			d = obDoc(t, obBirth())
			b.Writes, b.RevocationFiles, d.MainKeyBirth = []string{}, []string{}, b
		} else {
			d = obDoc(t, b)
		}
		if _, err := obRead(t, d); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: the refusal does not say %q: %v", name, c.says, err)
		}
	}
	// the outline of a plan refuses these labels first, so the check of the birth is asked itself
	at, err := planTime(obTime)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"A", "B"} {
		b := obBirth()
		b.Keys[0].Label = label
		if err := checkMainKeyBirth(b, at); err == nil || err.Error() != "keys[1].label" {
			t.Errorf("a new key with the label %s: %v", label, err)
		}
	}
}

func TestAOneKeyBirthAndATwoKeyBirthDoNotMix(t *testing.T) {
	second := obKey()
	second.Label, second.Card, second.Serial = "E", "root-d", "404"
	sealed := second.SealedFile.SHA256
	second.SealedFile.Path = files.SealedCardPath("root-d", sealed)
	two := func() *files.MainKeyBirthPlan {
		b := obBirth()
		b.Certifier, b.OverlapUntil = nil, "2027-05-26"
		b.Keys = []files.MainKeyPlan{obKey(), second}
		b.Keys[0].Role = string(wanted.RolePublished)
		return b
	}
	// pair is the birth of a new pair: the published key B certifies both, and the adopted key has no part in it (record 0035)
	pair := func() *files.MainKeyBirthPlan {
		b := two()
		b.Adopted, b.Certifier = nil, obBirth().Certifier
		return b
	}
	for name, c := range map[string]struct {
		birth   *files.MainKeyBirthPlan
		version int64
	}{
		"two keys":   {two(), files.FormatVersion},
		"a new pair": {pair(), files.ExtendedVersion},
	} {
		d := obDoc(t, c.birth)
		d.Version = c.version
		if _, err := obRead(t, d); err != nil {
			t.Fatalf("the plan of %s in version %d: %v", name, c.version, err)
		}
	}
	const (
		tooOld = "the file holds a member of version 2"
		tooNew = "version 1 can hold this file"
	)
	third := func(b *files.MainKeyBirthPlan) {
		k := second
		k.Label, k.Card, k.Serial = "F", "root-e", "505"
		k.SealedFile.Path = files.SealedCardPath("root-e", sealed)
		b.Keys = append(b.Keys, k)
	}
	certifier := func(b *files.MainKeyBirthPlan) { b.Certifier = obBirth().Certifier }
	// A case says what the plan is refused for in version 1 and in version 2: only the version that can hold the birth gives the reason.
	for name, c := range map[string]struct {
		from           func() *files.MainKeyBirthPlan
		edit           func(*files.MainKeyBirthPlan)
		first, younger string
	}{
		"two keys of one role":           {two, func(b *files.MainKeyBirthPlan) { b.Keys[1].Role = string(wanted.RolePublished) }, "keys[2].role", tooNew},
		"no adopted key":                 {two, func(b *files.MainKeyBirthPlan) { b.Adopted = nil }, "adopted", tooNew},
		"three keys":                     {two, third, "member applies", tooNew},
		"a certifier":                    {two, certifier, tooOld, "a birth of two keys that has a certifier replaces that key: it has no adopted key"},
		"a new pair":                     {pair, func(*files.MainKeyBirthPlan) {}, tooOld, ""},
		"a new pair and no earlier key":  {pair, func(b *files.MainKeyBirthPlan) { b.NoEarlierKey = true }, tooOld, "no_earlier_key"},
		"a new pair of a software key":   {pair, func(b *files.MainKeyBirthPlan) { b.ForSoftware = true }, tooOld, "for_software"},
		"a new pair and no overlap":      {pair, func(b *files.MainKeyBirthPlan) { b.OverlapUntil = "" }, tooOld, "the day the overlap ends"},
		"a new pair of one role":         {pair, func(b *files.MainKeyBirthPlan) { b.Keys[0].Role = string(wanted.RoleStandby) }, tooOld, "keys[1].role"},
		"a new pair on the card of B":    {pair, func(b *files.MainKeyBirthPlan) { b.Keys[1].Serial = b.Certifier.Serial }, tooOld, "keys[2].serial"},
		"a new pair with the label of B": {pair, func(b *files.MainKeyBirthPlan) { b.Keys[1].Label = "B" }, tooOld, "main_key_birth"},
		"one key of a new pair":          {pair, func(b *files.MainKeyBirthPlan) { b.Keys = b.Keys[1:] }, "overlap_until", tooNew},
		"three keys and a certifier":     {pair, third, "member applies", tooNew},
	} {
		for version, says := range map[int64]string{files.FormatVersion: c.first, files.ExtendedVersion: c.younger} {
			if says == "" {
				continue // the good plan, which is read above
			}
			b := c.from()
			d := obDoc(t, obBirth()) // the rest of a plan; the birth is put in as it is
			c.edit(b)
			b.Writes, b.RevocationFiles, d.MainKeyBirth, d.Applies, d.Version = []string{}, []string{}, b, nil, version
			for _, k := range b.Keys {
				d.Applies = append(d.Applies, Change{Change: files.ChangeMakeMainKey, Object: "openpgp/" + k.Label})
			}
			if _, err := obRead(t, d); err == nil || !strings.Contains(err.Error(), says) {
				t.Errorf("%s in version %d: the refusal does not say %q: %v", name, version, says, err)
			}
		}
	}
	// an unknown member of the certifier
	good, err := obRead(t, obDoc(t, obBirth()))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(good.JSON), `"certifier":{`, `"certifier":{"colour":"x",`, 1)
	if !json.Valid([]byte(text)) || text == string(good.JSON) {
		t.Fatal("the case changes nothing")
	}
	if _, err := ReadPlanOut([]byte(text)); err == nil || !strings.Contains(err.Error(), "colour") {
		t.Errorf("an unknown member: %v", err)
	}
}
