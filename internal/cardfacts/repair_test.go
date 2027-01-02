//go:build linux || darwin

package cardfacts_test

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

func nothing(string) bool { return false }

// early is a day between the adoption of the key from before and the birth of the main keys.
var early = severaltest.Adopted.AddDate(0, 0, 1)

// encryption is the one encryption key of the first folder.
func encryption(t *testing.T, in cardview.Input) cardview.Key {
	t.Helper()
	var out []cardview.Key
	for _, k := range in.Folders[0].Keys {
		if k.Role == cardview.RoleEncryption {
			out = append(out, k)
		}
	}
	if len(out) != 1 {
		t.Fatalf("%d encryption keys", len(out))
	}
	return out[0]
}

// A card that shows an ended encryption key can hold the only key for old mail. Its card file does not free it, because
// no ceremony has to have written the card.
func TestACardThatShowsTheKeyForOldMail(t *testing.T) {
	// The fingerprint of an encryption key from before ritueel, which only the certificate has.
	before := func(t *testing.T, b *severaltest.Bundle) string {
		t.Helper()
		b.Adopt()
		b.Bind("A", "encrypt", "", early)
		w := newWorld(t)
		w.owner("Ada", b.Dir)
		in, _ := w.clean(card(t, spare))
		return hex.EncodeToString(encryption(t, in).Fingerprint)
	}
	for name, make := range map[string]func(t *testing.T, b *severaltest.Bundle){
		"from before, and the main key was replaced and ended": func(t *testing.T, b *severaltest.Bundle) {
			before(t, b)
			b.Birth()
			b.RevokeKey("A", openpgp.Superseded)
		},
		"from before, and ended alone": func(t *testing.T, b *severaltest.Bundle) {
			old := before(t, b)
			b.Birth()
			b.Revoke("A", later, old)
		},
		"made by ritueel, loaded on the card, and ended alone": func(_ *testing.T, b *severaltest.Bundle) {
			b.Adopt()
			b.Birth()
			made := b.Make("B", 1, later)
			b.Load(severaltest.Card{Name: "day-a", Serial: dayCard}, made)
			b.Revoke("B", later.AddDate(0, 0, 1), made.Fingerprint)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := onCards(t, 2)
			make(t, b)
			cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
			w := newWorld(t)
			w.owner("Ada", b.Dir)
			in, v := w.clean(card(t, dayCard))
			allowed(t, "the card, emptied", v, cardview.NormalYes, cardview.NormalYes)
			k := encryption(t, in)
			if k.State != cardview.KeyEnded || in.Folders[0].Cards[0].OldMail != cardview.No {
				t.Errorf("the key is %+v, the cards are %+v", k, in.Folders[0].Cards)
			}
			_, v = w.clean(card(t, dayCard, at{"decryption", k.Public}))
			refused(t, "the card that shows the key", v, cardview.ReasonOldMail)
			_, v = w.clean(card(t, spare, at{"decryption", k.Public}))
			refused(t, "a card without a card file that shows the key", v, cardview.ReasonOldMail)
			_, v = w.clean(card(t, spare))
			allowed(t, "an empty spare card", v, cardview.NormalYes, cardview.NormalYes)
		})
	}
}

// A copy of a folder was taken while a birth ran, and the birth was closed there. In the folder itself it finished.
func TestTwoCopiesOfAFolder(t *testing.T) {
	const third = "8800002"
	b := company(t)
	c := b.Add("C", "A", replacesB)
	attest(t, b, "C")
	b.Files["ritueel.yaml"] = []byte(settings)
	b.Write()
	made := companyKey(t, b, "C", port.PurposeX509Root)
	whole := filepath.Join(t.TempDir(), "whole")
	if err := os.CopyFS(whole, os.DirFS(b.Dir)); err != nil {
		t.Fatal(err)
	}
	b.Close(c, nothing)
	shown := card(t, third, at{"86", made})

	w := newWorld(t)
	w.owner("Example", b.Dir)
	_, v := w.clean(shown)
	allowed(t, "only the copy that was closed is on the list", v, cardview.StrongerYes, cardview.NormalYes)
	if got := v.PIV; got.Verdict.SecondLine != "delete 1 unknown key" || len(got.Lines) != 1 || got.Lines[0].Answer != cardview.UnknownKey ||
		!strings.Contains(got.Lines[0].Text, "Your records here say that it was never used.") {
		t.Errorf("the part is %+v", got)
	}

	w = newWorld(t)
	w.owner("Example", b.Dir, whole)
	_, v = w.clean(shown)
	refused(t, "both copies are on the list", v, cardview.ReasonInUse)
}

// Nobody knows which card a card file is of that cannot be read. So every card is refused, also one without a name.
func TestACardFileThatCannotBeRead(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, dir string){
		"a later version": func(t *testing.T, dir string) { put(t, dir, "want/cards/server-a.yaml", []byte("version: 2\n")) },
		"no folder":       func(t *testing.T, dir string) { put(t, dir, "want/cards", []byte("?")) },
	} {
		t.Run(name, func(t *testing.T) {
			b := person(t, 2)
			w := newWorld(t)
			w.owner("Ada", b.Dir)
			spoil(t, b.Dir)
			r, v := w.read(card(t, newDay, at{"9a", stranger(t)}))
			refused(t, "a card that nothing names", v, cardview.ReasonRecords)
			says(t, r, "card file")
			if r.Input.PlansRead {
				t.Error("the plans are said to be read")
			}
		})
	}
}

// Nobody knows on which cards a subkey from before ritueel is.
func TestASubkeyFromBefore(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Bind("A", "sign", "old", early)
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	in, _ := w.clean(card(t, spare))
	wantKey(t, "the subkey", key(t, in, b.LastSubkey()), cardview.RoleSigning, cardview.KeyInUse, cardview.No)
	_, v := w.clean(hidden(card(t, spare), "signature"))
	refused(t, "a card that hides a key", v, cardview.ReasonRecords)
}

// closedBirth is a company whose birth of the root key C was closed, and the public key of that root.
func closedBirth(t *testing.T) (b *companytest.Bundle, c *companytest.Ceremony, made []byte) {
	t.Helper()
	b = company(t)
	c = b.Add("C", "A", replacesB)
	made = companyKey(t, b, "C", port.PurposeX509Root)
	b.Close(c, nothing)
	b.Files["ritueel.yaml"] = []byte(settings)
	return b, c, made
}

// inFolder asks for the keys of a company's folder.
func inFolder(t *testing.T, b *companytest.Bundle, c cardview.Card) (cardfacts.Result, cardview.View) {
	t.Helper()
	w := newWorld(t)
	w.ok(w.addAsItIs("Example", b.Dir))
	return w.read(c)
}

// A file of a completed ceremony holds a key that the journal of a closed one names: it may have been used.
func TestAKeyOfAClosedCeremonyInACompletedFile(t *testing.T) {
	const extra = "requests/late/request.pem"
	made := stranger(t)
	b := onCards(t, 2)
	b.FirstBirth(func(r *files.Record) { list(t, b.Dir, r, extra, publicPEM(made)) })
	b.StoppedBind("B", "sign", "day", severaltest.Card{Name: "day-b", Serial: newDay}, later)
	line, err := (&files.BirthLine{At: later.Format("2006-01-02T15:04:05Z07:00"), Label: "B", Purpose: files.PurposeCloudSigning,
		Store: "openpgp-card", Place: newDay + "/signature", PublicKeySHA256: files.Digest(made)}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	editNewest(t, b.Dir, func(r *files.Record) {
		r.Closes.BirthsSHA256, r.Closes.SignaturesSHA256 = files.Digest(append(line, '\n')), files.JournalAbsent
		put(t, b.Dir, "history/"+r.Closes.Ceremony+"/"+files.BirthsFile, append(line, '\n'))
	})
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	in, v := w.clean(card(t, newDay, at{"signature", made}))
	wantKey(t, "the key", key(t, in, made), cardview.RoleSigning, cardview.KeyInUse, cardview.Yes, newDay)
	refused(t, "the card", v, cardview.ReasonInUse)
}

// list writes a file and puts it into the list of a record.
func list(t *testing.T, dir string, r *files.Record, name string, data []byte) {
	t.Helper()
	put(t, dir, name, data)
	r.Artifacts = append(r.Artifacts, files.FileRef{Path: name, SHA256: files.Digest(data)})
	slices.SortFunc(r.Artifacts, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
}

// A journal that holds a line that this version cannot read: what it says before that line is in use.
func TestAJournalThatCannotBeRead(t *testing.T) {
	for name, line := range map[string]string{
		"a line of another form": `{"version":99}`,
		"another purpose":        `"purpose":"something-new"`,
		"another key store":      `"store":"something-new"`,
	} {
		t.Run(name, func(t *testing.T) {
			b, c, made := closedBirth(t)
			journal := c.Path(files.BirthsFile)
			b.Files[journal] = append(b.Files[journal], newLine(t, b.Files[journal], line)...)
			b.Write()
			r, v := inFolder(t, b, card(t, "8800002", at{"86", made}))
			if k := key(t, r.Input, made); k.State != cardview.KeyInUse || r.Input.Folders[0].Readable {
				t.Errorf("the key is %+v, readable %v", k, r.Input.Folders[0].Readable)
			}
			says(t, r, "the journal of births")
			refused(t, "the card", v, cardview.ReasonInUse)
		})
	}

	b := company(t)
	c := b.Add("C", "A", replacesB)
	b.Stop(c, nothing)
	put(t, b.Dir, "ritueel.yaml", []byte(settings))
	put(t, b.Dir, c.Path(files.BirthsFile), []byte("{\"version\":99}\n"))
	r, _ := inFolder(t, b, card(t, spare))
	if r.Input.Folders[0].Readable {
		t.Error("the folder is readable, and the journal of its open ceremony is not")
	}
	says(t, r, "the journal of births")
}

// newLine is a whole line, or the last line of the journal with the member put in place of its own.
func newLine(t *testing.T, journal []byte, text string) []byte {
	t.Helper()
	if strings.HasPrefix(text, "{") {
		return []byte(text + "\n")
	}
	lines := strings.Split(strings.TrimSpace(string(journal)), "\n")
	last := lines[len(lines)-1]
	member, _, _ := strings.Cut(text, ":")
	_, rest, ok := strings.Cut(last, member+`:"`)
	value, _, ok2 := strings.Cut(rest, `"`)
	if !ok || !ok2 {
		t.Fatalf("no member %s in %s", member, last)
	}
	return []byte(strings.Replace(last, member+`:"`+value+`"`, text, 1) + "\n")
}

// The journal of births and the copy of the card file name two cards for one key.
func TestTwoCardsForOneKey(t *testing.T) {
	b := person(t, 2)
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
	copied := "want/cards/day-a.yaml"
	data := []byte("version: 1\nserial: \"" + newDay + "\"\nkind: day-to-day\napplications: [openpgp]\n")
	put(t, b.Dir, newest(t, b.Dir)+"/"+files.WantedDir+"/"+copied, data)
	editNewest(t, b.Dir, func(r *files.Record) {
		for i, f := range r.Wanted {
			if f.Path == copied {
				r.Wanted[i].SHA256 = files.Digest(data)
			}
		}
	})
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	r, v := w.read(card(t, spare))
	says(t, r, "more than one card for one key")
	wantKey(t, "the key", key(t, r.Input, b.LastSubkey()), cardview.RoleSigning, cardview.KeyInUse, cardview.No, dayCard, newDay)
	if r.Input.Folders[0].Readable {
		t.Errorf("the folder is readable: %+v", v)
	}
}

// A completed ceremony made a key on a card, and no file of it holds the key.
func TestABirthOfACompletedCeremonyThatNoFileExplains(t *testing.T) {
	b := person(t, 2)
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
	odd := stranger(t)
	journal := newest(t, b.Dir) + "/" + files.BirthsFile
	data, err := os.ReadFile(filepath.Join(b.Dir, journal))
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, newLine(t, data, `"public_key_sha256":"`+files.Digest(odd)+`"`)...)
	put(t, b.Dir, journal, data)
	editNewest(t, b.Dir, func(r *files.Record) { r.BirthsSHA256 = files.Digest(data) })
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	r, v := w.read(card(t, dayCard, at{"authentication", odd}))
	says(t, r, "made a key that no file explains")
	wantKey(t, "the key", key(t, r.Input, odd), cardview.RoleSigning, cardview.KeyInUse, cardview.Yes, dayCard)
	refused(t, "the card that shows it", v, cardview.ReasonInUse, cardview.ReasonFolder)
}

// The plan of an open ceremony is one that can be read, but not the one that its attempt names.
func TestTheWrongPlanOfAnOpenCeremony(t *testing.T) {
	b := person(t, 2)
	other, err := os.ReadFile(filepath.Join(b.Dir, newest(t, b.Dir), files.PlanFile))
	if err != nil {
		t.Fatal(err)
	}
	b.StoppedBind("B", "sign", "day", severaltest.Card{Name: "day-b", Serial: newDay}, later)
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	w.ok(os.RemoveAll(filepath.Join(b.Dir, newest(t, b.Dir))))
	put(t, b.Dir, newest(t, b.Dir)+"/"+files.PlanFile, other)
	r, v := w.read(card(t, newDay))
	refused(t, "the card of the ceremony", v, cardview.ReasonRecords)
	says(t, r, "is not the file that the record names")
}

// A file that a completed record lists holds a key that no record explains.
func TestAKeyInACompletedFileThatNoRecordExplains(t *testing.T) {
	const extra = "roots/B/attestation/slot-99.pem"
	odd := stranger(t)
	b := person(t, 2)
	b.ApplyNothing()
	editNewest(t, b.Dir, func(r *files.Record) { list(t, b.Dir, r, extra, publicPEM(odd)) })
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	r, v := w.read(card(t, spare, at{"9a", odd}))
	says(t, r, extra+" holds a key that no record explains")
	wantKey(t, "the key", key(t, r.Input, odd), cardview.RoleOther, cardview.KeyInUse, cardview.No)
	refused(t, "a card that shows it", v, cardview.ReasonInUse)
}

// A plain request says nothing of where its key is.
func TestThePlainRequestOfAnIntermediate(t *testing.T) {
	b := company(t)
	q := requesttest.NewPlain(t, "mesh-2026")
	b.Renew("A", companytest.Renewal{Request: q, Names: []string{"mesh.example.org"}})
	w := newWorld(t)
	w.owner("Example", b.Dir)
	in, _ := w.clean(card(t, spare))
	wantKey(t, "the intermediate", key(t, in, der(t, &q.Key.PublicKey)), cardview.RoleOther, cardview.KeyInUse, cardview.No)
	_, v := w.clean(hidden(card(t, spare), "signature"))
	refused(t, "a card that hides a key", v, cardview.ReasonRecords)
}

// Whether a card is an old one is not known when the main keys cannot be read.
func TestTheOldMailWithoutTheMainKeys(t *testing.T) {
	b := person(t, 2)
	cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
	put(t, b.Dir, "roots/B/root.json", []byte(`{"version":99}`))
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	r, v := w.read(card(t, dayCard))
	refused(t, "the card", v, cardview.ReasonFolder, cardview.ReasonRecords)
	if c := r.Input.Folders[0].Cards; len(c) != 1 || c[0].OldMail != cardview.Unknown {
		t.Errorf("the cards are %+v", c)
	}
}

// A link in the default place is not followed: what lies behind it is not known.
func TestALinkInTheDefaultPlace(t *testing.T) {
	for name, where := range map[string]string{"of an owner": "ada", "of a folder": "ada/gpg"} {
		t.Run(name, func(t *testing.T) {
			b := person(t, 2)
			w := newWorld(t)
			w.ok(w.store.Save(w.list))
			link := filepath.Join(w.store.DataPath(), filepath.FromSlash(where))
			w.ok(os.MkdirAll(filepath.Dir(link), 0o700))
			w.ok(os.Symlink(b.Dir, link))
			r, v := w.read(card(t, spare))
			refused(t, "a card that nothing names", v, cardview.ReasonRecords)
			if len(r.NotRead) == 0 {
				t.Error("nothing says what was not read")
			}
		})
	}
}

// The card gave the certificate of a slot for another key than the records name.
func TestAnAttestationOfAnotherKey(t *testing.T) {
	b := company(t)
	slot := "-" + files.RootCardSlots(companytest.Row)[0] + ".pem"
	b.Files["roots/A/attestation/slot"+slot] = b.Files["roots/B/attestation/slot"+slot]
	b.Files["ritueel.yaml"] = []byte(settings)
	b.Write()
	r, _ := inFolder(t, b, card(t, spare))
	says(t, r, "is not a certificate of the key that the records name")
}

// The root file of a key on a card has the serial number of no card.
func TestARootWithoutItsCard(t *testing.T) {
	b := severaltest.New(t)
	b.Attested = true
	b.EditRoot = func(r *files.RootJSON) { r.StoreRef.Serial = "0" }
	b.Adopt()
	b.Birth()
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	r, _ := w.read(card(t, spare))
	says(t, r, "does not name its card")
	wantKey(t, "the key", key(t, r.Input, mainKey(t, b, "B")), cardview.RoleMainKey, cardview.KeyInUse, cardview.No)
}

// The evidence of a request has the serial number of no card. The card file alone does not prove where the key is.
func TestEvidenceThatNamesNoCard(t *testing.T) {
	b := person(t, 2)
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, false, later)
	editNewest(t, b.Dir, func(r *files.Record) {
		q := &r.Requests[0]
		q.Store, q.Policy.Policy.Stores = "openpgp-card", []string{"openpgp-card"}
		q.Evidence = map[string]any{
			files.EvidenceSlot: "signature", files.EvidenceSerial: "0", files.EvidenceFingerprint: q.Key,
			files.EvidenceCreated: "2026-03-11T10:00:00Z", files.EvidencePolicyRead: false, files.EvidenceBundleVersion: "1",
			files.EvidenceBundleSHA256: strings.Repeat("0", 64), files.EvidenceFirmware: "5.7.4", files.EvidenceTouch: "on",
		}
	})
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	r, _ := w.read(card(t, spare))
	wantKey(t, "the key", key(t, r.Input, b.LastSubkey()), cardview.RoleSigning, cardview.KeyInUse, cardview.No, dayCard)
}
