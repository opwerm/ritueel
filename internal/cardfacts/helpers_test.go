//go:build linux || darwin

package cardfacts_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The serial numbers of the cards of the tests. No record names the spare card.
const (
	rootOne = "1111111"
	rootTwo = "2222222"
	dayCard = "3333333"
	newDay  = "4444444"
	spare   = "9999999"
)

const settings = `version: 1
name: Example
release_address: release@example.org
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
`

// world is a person with a list in a home folder made for the test.
type world struct {
	t     *testing.T
	home  string
	store *owners.Store
	list  *owners.List
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, home: t.TempDir(), list: &owners.List{}}
	s, err := owners.Open(w.home, "")
	w.ok(err)
	w.store = s
	return w
}

func (w *world) ok(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

// owner puts an owner with folders into the list. Each folder gets settings that can be read, when it is there.
func (w *world) owner(name string, dirs ...string) owners.Owner {
	w.t.Helper()
	_, err := w.list.AddOwner(name)
	w.ok(err)
	for _, dir := range dirs {
		w.ok(w.list.AddBundle(name, dir))
		if _, err := os.Stat(dir); err == nil {
			put(w.t, dir, "ritueel.yaml", []byte(settings))
		}
	}
	return *w.list.Owner(name)
}

// addAsItIs is [world.owner] for a folder that has settings of its own.
func (w *world) addAsItIs(name, dir string) error {
	if _, err := w.list.AddOwner(name); err != nil {
		return err
	}
	return w.list.AddBundle(name, dir)
}

func (w *world) card(serial, name string) {
	w.t.Helper()
	w.ok(w.list.SetCard(serial, name, ""))
}

// read writes the list and asks for the card.
func (w *world) read(card cardview.Card) (cardfacts.Result, cardview.View) {
	w.t.Helper()
	w.ok(w.store.Save(w.list))
	r := cardfacts.Read(context.Background(), w.home, "", card)
	return r, cardview.Of(r.Input)
}

// clean asks for the card and fails when anything was not read.
func (w *world) clean(card cardview.Card) (cardview.Input, cardview.View) {
	w.t.Helper()
	r, v := w.read(card)
	for _, n := range r.NotRead {
		w.t.Errorf("not read: %s %s: %s", n.Owner, n.Path, n.Why)
	}
	return r.Input, v
}

func put(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func cardFile(t *testing.T, dir, name, serial, kind string) {
	t.Helper()
	applications := "openpgp"
	if kind == "root" {
		applications = "piv"
	}
	put(t, dir, "want/cards/"+name+".yaml", []byte("version: 1\nserial: \""+serial+"\"\nkind: "+kind+"\napplications: ["+applications+"]\n"))
}

// at is a key in a place of a card.
type at struct {
	place string
	key   []byte
}

// card is a whole read of a card with the keys, and no key in every other place.
func card(t *testing.T, serial string, keys ...at) cardview.Card {
	t.Helper()
	n, err := strconv.ParseUint(serial, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	c := cardview.Card{
		Serial: uint32(n), Firmware: "5.7.4", Whole: true, Passkeys: cardview.Yes, PIVBlocked: cardview.No, OpenPGPBlocked: cardview.No,
		PasskeysBlocked: cardview.No, ConfigLocked: cardview.No, FIPS: cardview.No, BioMultiProtocol: cardview.No,
	}
	used := 0
	place := func(id string) cardview.Place {
		for _, k := range keys {
			if k.place == id {
				used++
				return cardview.Place{ID: id, Presence: cardview.PlaceHasKey, Algorithm: "P-384", Public: k.key}
			}
		}
		return cardview.Place{ID: id, Presence: cardview.PlaceNoKey}
	}
	for _, id := range evidencepiv.Slots() {
		c.PIV = append(c.PIV, place(id))
	}
	for _, id := range []string{"signature", "decryption", "authentication"} {
		c.OpenPGP = append(c.OpenPGP, place(id))
	}
	if used != len(keys) {
		t.Fatalf("the card took %d of %d keys", used, len(keys))
	}
	return c
}

// hidden is the card with a key in the place that shows no public key.
func hidden(c cardview.Card, id string) cardview.Card {
	c.OpenPGP = slices.Clone(c.OpenPGP)
	for i, p := range c.OpenPGP {
		if p.ID == id {
			c.OpenPGP[i] = cardview.Place{ID: id, Presence: cardview.PlaceHasKey}
		}
	}
	return c
}

func der(t *testing.T, public any) []byte {
	t.Helper()
	out, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func publicPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func stranger(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return der(t, &k.PublicKey)
}

// refused wants every part refused, each with every one of the reasons.
func refused(t *testing.T, what string, v cardview.View, reasons ...string) {
	t.Helper()
	for part := cardview.PartPIV; part <= cardview.PartPasskeys; part++ {
		got := v.Part(part).Verdict
		var have []string
		for _, r := range got.Refusals {
			have = append(have, r.Reason)
		}
		if got.Kind != cardview.Refused {
			t.Errorf("%s: part %d is ALLOWED (%d)", what, part, got.Kind)
		}
		for _, r := range reasons {
			if !slices.Contains(have, r) {
				t.Errorf("%s: part %d is refused for %q, want %q among them", what, part, have, r)
			}
		}
	}
}

// allowed wants the kinds for the PIV part and for the OpenPGP part.
func allowed(t *testing.T, what string, v cardview.View, piv, openPGP cardview.Kind) {
	t.Helper()
	for part, want := range map[cardview.Part]cardview.Kind{cardview.PartPIV: piv, cardview.PartOpenPGP: openPGP, cardview.PartPasskeys: cardview.StrongerYes} {
		if got := v.Part(part).Verdict; got.Kind != want {
			t.Errorf("%s: part %d is %d %+v, want %d", what, part, got.Kind, got.Refusals, want)
		}
	}
}

// key is the one key of the input with the public key.
func key(t *testing.T, in cardview.Input, public []byte) cardview.Key {
	t.Helper()
	var out []cardview.Key
	for _, f := range in.Folders {
		for _, k := range f.Keys {
			if k.PublicSHA256 == files.Digest(public) {
				out = append(out, k)
			}
		}
	}
	if len(out) != 1 {
		t.Fatalf("the input has the key %d times", len(out))
	}
	return out[0]
}

func wantKey(t *testing.T, what string, k cardview.Key, role cardview.Role, state cardview.KeyState, told cardview.Tri, homes ...string) {
	t.Helper()
	var have []string
	for _, h := range k.Homes {
		have = append(have, h.Serial)
	}
	slices.Sort(have)
	if k.Role != role || k.State != state || k.HomesTold != told || !slices.Equal(have, homes) {
		t.Errorf("%s: role %d, state %d, homes told %d, homes %q; want %d, %d, %d, %q", what, k.Role, k.State, k.HomesTold, have, role, state, told, homes)
	}
}

// says wants a reason with the words among what was not read.
func says(t *testing.T, r cardfacts.Result, words string) {
	t.Helper()
	if !slices.ContainsFunc(r.NotRead, func(n cardfacts.NotRead) bool { return strings.Contains(n.Path+" "+n.Why, words) }) {
		t.Errorf("not read is %+v, want %q in it", r.NotRead, words)
	}
}

// person is a bundle with an adopted key A, and the keys B and C that were made on two root cards in the row.
func person(t *testing.T, row int64) *severaltest.Bundle {
	t.Helper()
	b := onCards(t, row)
	b.Adopt()
	b.Birth()
	return b
}

func onCards(t *testing.T, row int64) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Attested = true
	b.EditRoot = func(r *files.RootJSON) {
		r.StoreRef = &files.StoreRef{Serial: map[string]string{"B": rootOne, "C": rootTwo}[r.Label], Row: row}
	}
	return b
}

func mainKey(t *testing.T, b *severaltest.Bundle, label string) []byte {
	t.Helper()
	return der(t, b.Signer(label).Public())
}

var later = severaltest.Born.AddDate(0, 0, 10)

// company is a bundle with the root keys A and B on the cards root-1 and root-2. The certificates of their slots are made
// real, as the cards give them.
func company(t *testing.T) *companytest.Bundle {
	t.Helper()
	b := companytest.New(t)
	b.Birth("A", "B")
	attest(t, b, "A", "B")
	b.Write()
	return b
}

func attest(t *testing.T, b *companytest.Bundle, labels ...string) {
	t.Helper()
	for _, label := range labels {
		for i, purpose := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
			k, ok := b.Signer(label, purpose).(*ecdsa.PrivateKey)
			if !ok {
				t.Fatalf("the root %s has no key for %s", label, purpose)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: companytest.Born, NotAfter: companytest.Born.AddDate(1, 0, 0)}
			data, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
			if err != nil {
				t.Fatal(err)
			}
			b.Files["roots/"+label+"/attestation/slot-"+files.RootCardSlots(companytest.Row)[i]+".pem"] =
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})
		}
	}
}

func companyKey(t *testing.T, b *companytest.Bundle, label, purpose string) []byte {
	t.Helper()
	return der(t, b.Signer(label, purpose).Public())
}

// newest is the folder of the newest ceremony of a bundle.
func newest(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "history"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("no history: %v", err)
	}
	return "history/" + entries[len(entries)-1].Name()
}

// editNewest changes the newest record of a bundle.
func editNewest(t *testing.T, dir string, edit func(*files.Record)) {
	t.Helper()
	p := newest(t, dir) + "/" + files.RecordFile
	data, err := os.ReadFile(filepath.Join(dir, p))
	if err != nil {
		t.Fatal(err)
	}
	r, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	edit(r)
	r.Version = r.LowestVersion()
	if data, err = r.Canonical(); err == nil {
		_, err = files.ReadRecord(data)
	}
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, p, data)
}

// toCloud makes the newest ceremony of the bundle, which bound a signing key of the entry under the key with the label at
// [later], one whose key is in a cloud key service.
func toCloud(t *testing.T, b *severaltest.Bundle, label, entry string) {
	t.Helper()
	account, policy := strings.Repeat("1234", 3), strings.Repeat("8", 64)
	role := func(name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	arn := "arn:aws:kms:eu-central-1:" + account + ":key/" + strings.Join([]string{"0a1b2c3d", "0a1b", "0a1b", "0a1b", "0a1b2c" + "3d4e5f"}, "-")
	folder, public, stamp := newest(t, b.Dir)+"/", files.Digest(b.LastSubkey()), later.Format(time.RFC3339)
	load := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(b.Dir, folder+name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	keep := func(data []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	plan, err := files.ReadPlan(load(files.PlanFile))
	if err != nil {
		t.Fatal(err)
	}
	plan.CloudSigningKey = &files.CloudSigningPlan{Account: account, Region: "eu-central-1", AdminRole: role("ceremony"), SigningRole: role("signing"),
		DeletionRole: role("deletion"), PolicySHA256: policy}
	plan.Bindings = []byte(`{"label":"` + label + `","subkeys":[{"created":"` + stamp + `","request":"` + entry + `"}]}`)
	plan.Version = plan.LowestVersion()
	planned := keep(plan.Canonical())
	put(t, b.Dir, folder+files.PlanFile, planned)
	attempt, err := files.ReadAttempt(load(files.AttemptFile))
	if err != nil {
		t.Fatal(err)
	}
	attempt.PlanSHA256 = files.Digest(planned)
	put(t, b.Dir, folder+files.AttemptFile, keep(attempt.Canonical()))

	var births []byte
	for _, l := range []files.BirthLine{
		{Step: files.StepAsked, Place: plan.CloudSigningKey.KeyPlace()}, {Step: files.StepMade, Place: arn}, {Place: arn, PublicKeySHA256: public},
	} {
		l.At, l.Label, l.Purpose, l.Store = stamp, label, files.PurposeCloudSigning, files.StoreAWSKMS
		births = append(append(births, keep(l.Canonical())...), '\n')
	}
	put(t, b.Dir, folder+files.BirthsFile, births)
	editNewest(t, b.Dir, func(r *files.Record) {
		r.PlanSHA256, r.BirthsSHA256 = files.Digest(planned), files.Digest(births)
		q := &r.Requests[0]
		q.Store, q.Evidence = files.StoreAWSKMS, map[string]any{"key_arn": arn, "policy_sha256": policy, "public_key_sha256": public}
		q.Policy.Policy.Stores, q.Policy.Delegation.Card = []string{files.StoreAWSKMS}, ""
		r.CloudSigningKey = &files.CloudSigningKey{RoleSession: "arn:aws:sts::" + account + ":assumed-role/ceremony/person", KeyARN: arn, PolicySHA256: policy}
		r.Confirmation = &files.Confirmation{By: files.ConfirmedTyped, At: stamp}
	})
}

// The key C takes the place of B, a hundred days after the birth, and B ends a hundred and fifty days later.
var (
	overlapEnds = companytest.Born.Truncate(24*time.Hour).AddDate(0, 0, 250)
	replacesB   = companytest.Addition{Replaces: "B", Until: overlapEnds.Format(time.DateOnly)}
	endsB       = companytest.Retirement{ReplacedBy: "C", Until: overlapEnds, After: 151 * 24 * time.Hour}
)
