package software

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

var ekCreated = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// ekKit is the content of a backup of a new subkey under a primary, with the certificate that holds the subkey.
type ekKit struct {
	key  *EncryptionKey
	cert []byte
}

func ekDigest(t testing.TB, cert []byte) openpgp.HeldDigest {
	t.Helper()
	sum := sha256.Sum256(cert)
	d, err := openpgp.ParseHeldDigest(hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func ekScalar(t testing.TB) []byte {
	t.Helper()
	s, err := openpgp.GenerateEncryptionScalar(nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ekMake binds the subkey of a scalar under the primary of fk and writes the block, as a ceremony does.
func ekMake(t testing.TB, fk *openpgp.ForeignKey, scalar []byte, created time.Time) ekKit {
	t.Helper()
	secret, err := fk.OpenSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Wipe)
	issuer, err := openpgp.NewAdoptedIssuer(fk, secret.Signer())
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, created)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(nil, issuer, sub, created.Add(time.Hour))
	if err != nil {
		t.Fatalf("BindAdoptedEncryptionSubkey: %v", err)
	}
	cert, err := openpgp.MergeBindings(fk.Certificate(), ekDigest(t, fk.Certificate()), binding)
	if err != nil {
		t.Fatalf("MergeBindings: %v", err)
	}
	block, err := openpgp.EncryptionSecretBlock(cert, ekDigest(t, cert), scalar)
	if err != nil {
		t.Fatalf("EncryptionSecretBlock: %v", err)
	}
	return ekKit{cert: cert, key: &EncryptionKey{
		Primary: fk.Primary.Fingerprint, Fingerprint: sub.Fingerprint(), Created: created, Generation: 1,
		Ceremony: "2026-01-02-apply", SecretKey: NewKeySecret(bytes.Clone(scalar)), OpenPGP: NewKeySecret(block),
	}}
}

// ekMember is one member of the content: its name and its value as JSON.
type ekMember struct{ name, value string }

func ekQuote(t testing.TB, s string) string {
	t.Helper()
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(s); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// ekMembers are the members of the content of k in the canonical order, written apart from the code under test.
func ekMembers(t testing.TB, k *EncryptionKey) []ekMember {
	t.Helper()
	return []ekMember{
		{"algorithm", `"cv25519"`},
		{"ceremony", ekQuote(t, k.Ceremony)},
		{"created", ekQuote(t, k.Created.Format("2006-01-02T15:04:05Z"))},
		{"fingerprint", ekQuote(t, k.Fingerprint)},
		{"generation", fmt.Sprint(k.Generation)},
		{"kdf", `"sha256-aes128"`},
		{"openpgp", ekQuote(t, string(k.OpenPGP.Value()))},
		{"primary", ekQuote(t, k.Primary)},
		{"secret_key", ekQuote(t, base64.StdEncoding.EncodeToString(k.SecretKey.Value()))},
		{"type", `"openpgp-encryption-key"`},
		{"version", "1"},
	}
}

func ekJSON(members []ekMember) string {
	parts := make([]string, len(members))
	for i, m := range members {
		parts[i] = `"` + m.name + `":` + m.value
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// ekWords are the forms of the two secrets that no error and no text may hold.
func ekWords(k *EncryptionKey) []string {
	s, block := k.SecretKey.Value(), k.OpenPGP.Value()
	line := strings.Split(string(block), "\n")
	words := []string{
		string(s[1:9]), hex.EncodeToString(s[1:9]), base64.StdEncoding.EncodeToString(s)[:16],
		strings.Trim(fmt.Sprintf("%v", s[1:9]), "[]"), line[len(line)/2], line[len(line)-4], testPass,
	}
	return words
}

func ekNoSecret(t testing.TB, what, text string, words []string) {
	t.Helper()
	for _, w := range words {
		if w != "" && strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
			t.Errorf("%s: a secret is in the text: %s", what, text)
			return
		}
	}
}

func ekAny(*EncryptionKey) error { return nil }

func ekRefused(t testing.TB, what string, file []byte, words []string) {
	t.Helper()
	k, err := OpenEncryptionKey([]byte(testPass), file, ekAny)
	if k != nil || !errors.Is(err, ErrBackupFile) || errors.Is(err, ErrWrongPassphrase) || Code(err) != "backup-wrong" {
		t.Errorf("%s: %v", what, err)
		return
	}
	ekNoSecret(t, what, err.Error(), words)
}

func TestABackupOpensAgainAndHoldsTheCanonicalContent(t *testing.T) {
	lowWork(t)
	kit := ekMake(t, adFresh(t, "ed25519"), ekScalar(t), ekCreated)
	k := kit.key
	file, err := SealEncryptionKey([]byte(testPass), k)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, k.SecretKey.Value()) || bytes.Contains(file, []byte("PRIVATE KEY")) {
		t.Fatal("a secret is in the file")
	}
	// By hand: the library of age alone opens it.
	id, err := age.NewScryptIdentity(testPass)
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(file), id)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if want := ekJSON(ekMembers(t, k)); err != nil || string(plain) != want {
		t.Fatalf("%v:\n%s\nwant\n%s", err, plain, want)
	}
	if err := CheckEncryptionKeyFile(file); err != nil {
		t.Fatal(err)
	}
	path, err := EncryptionKeyPath(k.Fingerprint, file)
	if err != nil {
		t.Fatal(err)
	}
	named, err := CheckEncryptionKeyPath(path, file)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenEncryptionKey([]byte(testPass), file, EncryptionKeyOf(k.Primary, named, 1))
	if err != nil {
		t.Fatal(err)
	}
	if !SameEncryptionKey(got, k) || !SameEncryptionKey(k, got) {
		t.Error("another content")
	}
	scalar, block := got.SecretKey.Value(), got.OpenPGP.Value()
	got.Wipe()
	if !bytes.Equal(scalar, make([]byte, 32)) || !bytes.Equal(block, make([]byte, len(block))) {
		t.Error("Wipe left a value")
	}
	var none *EncryptionKey
	none.Wipe()
	if (KeySecret{}).Value() != nil {
		t.Error("the zero secret holds something")
	}
}

func TestEveryMemberOfABackupIsHeld(t *testing.T) {
	lowWork(t)
	fk := adFresh(t, "ed25519")
	scalar := ekScalar(t)
	k := ekMake(t, fk, scalar, ekCreated).key
	members := ekMembers(t, k)
	words := ekWords(k)
	ekRefusedNot := func(content string) {
		t.Helper()
		got, err := OpenEncryptionKey([]byte(testPass), sealedOf(t, content), ekAny)
		if err != nil {
			t.Fatalf("the content as built does not open: %v", err)
		}
		got.Wipe()
	}
	ekRefusedNot(ekJSON(members))

	cases := map[string]string{}
	for i, m := range members {
		with := func(repl ...ekMember) string {
			out := append([]ekMember{}, members[:i]...)
			out = append(out, repl...)
			return ekJSON(append(out, members[i+1:]...))
		}
		cases[m.name+" missing"] = with()
		cases[m.name+" doubled"] = with(m, m)
		cases[m.name+" in another case"] = with(ekMember{strings.ToUpper(m.name[:1]) + m.name[1:], m.value})
		cases[m.name+" null"] = with(ekMember{m.name, "null"})
		cases[m.name+" empty"] = with(ekMember{m.name, `""`})
	}
	other := ekScalar(t)
	change := func(name, value string) string {
		out := append([]ekMember{}, members...)
		for i := range out {
			if out[i].name == name {
				if out[i].value == value {
					t.Fatalf("%s is not changed", name)
				}
				out[i].value = value
				return ekJSON(out)
			}
		}
		t.Fatalf("no member %s", name)
		return ""
	}
	flip := func(fp string) string {
		if fp[0] == '0' {
			return "1" + fp[1:]
		}
		return "0" + fp[1:]
	}
	sameScalar := ekMake(t, adFresh(t, "ed25519"), scalar, ekCreated).key
	later := ekMake(t, fk, scalar, ekCreated.Add(time.Second)).key
	another := ekMake(t, fk, other, ekCreated).key
	block := func(o *EncryptionKey) string { return ekQuote(t, string(o.OpenPGP.Value())) }
	for name, content := range map[string]string{
		"another version":           change("version", "2"),
		"version of text":           change("version", `"1"`),
		"another type":              change("type", `"openpgp-encryption-keys"`),
		"another algorithm":         change("algorithm", `"cv448"`),
		"another kdf":               change("kdf", `"sha512-aes256"`),
		"another primary":           change("primary", ekQuote(t, flip(k.Primary))),
		"primary in capitals":       change("primary", ekQuote(t, strings.ToUpper(k.Primary))),
		"another fingerprint":       change("fingerprint", ekQuote(t, flip(k.Fingerprint))),
		"fingerprint in capitals":   change("fingerprint", ekQuote(t, strings.ToUpper(k.Fingerprint))),
		"a later creation":          change("created", `"2026-01-02T03:04:06Z"`),
		"a fraction of a second":    change("created", `"2026-01-02T03:04:05.000Z"`),
		"an offset":                 change("created", `"2026-01-02T04:04:05+01:00"`),
		"created not a time":        change("created", `"2026-01-02"`),
		"generation zero":           change("generation", "0"),
		"generation below zero":     change("generation", "-1"),
		"generation of text":        change("generation", `"1"`),
		"generation 1.0":            change("generation", "1.0"),
		"bad ceremony":              change("ceremony", `"a/b"`),
		"another secret key":        change("secret_key", ekQuote(t, base64.StdEncoding.EncodeToString(other))),
		"a short secret key":        change("secret_key", ekQuote(t, base64.StdEncoding.EncodeToString(scalar[:31]))),
		"a key that is not clamped": change("secret_key", ekQuote(t, base64.StdEncoding.EncodeToString(append([]byte{scalar[0] | 1}, scalar[1:]...)))),
		"a secret key in hex":       change("secret_key", ekQuote(t, hex.EncodeToString(scalar))),
		"the block of another key":  change("openpgp", block(another)),
	} {
		cases[name] = content
	}
	for name, content := range map[string]string{
		"the block under another primary":      change("openpgp", block(sameScalar)),
		"the block with another creation time": change("openpgp", block(later)),
		"a block that does not read":           change("openpgp", ekQuote(t, string(k.OpenPGP.Value())+"x")),
		"not JSON":                             "x" + ekJSON(members),
		"cut":                                  ekJSON(members)[:200],
		"not canonical":                        "{ " + ekJSON(members)[1:],
		"a line feed at the end":               ekJSON(members) + "\n",
		"an unknown member":                    `{"spare":1,` + ekJSON(members)[1:],
		"the secrets of a card":                testContent,
		"too long":                             change("ceremony", ekQuote(t, strings.Repeat("a", maxEncryptionKeyContent))),
	} {
		cases[name] = content
	}
	words = append(words, ekWords(another)...)
	for name, content := range cases {
		ekRefused(t, name, sealedOf(t, content), words)
	}
	// The words tell which of the checks of the block refused it.
	for content, why := range map[string]string{
		change("openpgp", block(another)): "holds another secret key",
		change("openpgp", block(later)):   "with another creation time",
	} {
		if _, err := OpenEncryptionKey([]byte(testPass), sealedOf(t, content), ekAny); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("want %q: %v", why, err)
		}
	}
}

func TestSealRefusesABackupThatOpenWouldRefuse(t *testing.T) {
	lowWork(t)
	fk := adFresh(t, "ed25519")
	scalar := ekScalar(t)
	kit := ekMake(t, fk, scalar, ekCreated)
	another := ekMake(t, fk, ekScalar(t), ekCreated).key
	words := ekWords(kit.key)
	for name, change := range map[string]func(*EncryptionKey){
		"primary":       func(k *EncryptionKey) { k.Primary = another.Fingerprint },
		"fingerprint":   func(k *EncryptionKey) { k.Fingerprint = another.Fingerprint },
		"created":       func(k *EncryptionKey) { k.Created = k.Created.Add(time.Second) },
		"fraction":      func(k *EncryptionKey) { k.Created = k.Created.Add(time.Millisecond) },
		"generation":    func(k *EncryptionKey) { k.Generation = 0 },
		"ceremony":      func(k *EncryptionKey) { k.Ceremony = "" },
		"no secret key": func(k *EncryptionKey) { k.SecretKey = KeySecret{} },
		"no block":      func(k *EncryptionKey) { k.OpenPGP = KeySecret{} },
		"another block": func(k *EncryptionKey) { k.OpenPGP = another.OpenPGP },
	} {
		k := *kit.key
		change(&k)
		file, err := SealEncryptionKey([]byte(testPass), &k)
		if file != nil || !errors.Is(err, ErrBackupFile) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		ekNoSecret(t, name, err.Error(), words)
	}
	k := *kit.key
	k.OpenPGP = NewKeySecret(bytes.Repeat([]byte{'a'}, maxEncryptionKeyContent))
	file, err := SealEncryptionKey([]byte(testPass), &k)
	if file != nil || !errors.Is(err, ErrBackupFile) || !strings.Contains(err.Error(), "the content is longer than 12288 bytes") {
		t.Errorf("a content that is too large: %v", err)
	}
	if _, err := SealEncryptionKey([]byte(testPass), nil); !errors.Is(err, ErrParams) {
		t.Errorf("nil content: %v", err)
	}
	_, err = SealEncryptionKey([]byte("fourteen chars"), kit.key)
	wantRefusal(t, err, ErrPassphrase, "passphrase")
}

// The largest block of a real key: an RSA-4096 primary with a user ID near the longest one that is read.
func TestABackupOfAnRSAKeyWithALongUserIDFits(t *testing.T) {
	lowWork(t)
	base := adoptedNamed(t, "rsa4096")
	entities, err := pgp.ReadKeyRing(bytes.NewReader(base.export(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	e := entities[0]
	long := strings.Repeat("q", openpgp.MaxForeignUserIDBytes-len(" <long@example.org>"))
	if err := e.AddUserId(long, "", "long@example.org", base.cfg); err != nil {
		t.Fatal(err)
	}
	primary := true
	for name, id := range e.Identities {
		is := strings.HasPrefix(name, long)
		id.SelfSignature.IsPrimaryId = nil
		if is {
			id.SelfSignature.IsPrimaryId = &primary
		}
		if err := id.SelfSignature.SignUserId(id.UserId.Id, e.PrimaryKey, e.PrivateKey, base.cfg); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := e.SerializePrivateWithoutSigning(&buf, base.cfg); err != nil {
		t.Fatal(err)
	}
	fk, err := openpgp.ReadForeignKey(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fk.Wipe)
	k := ekMake(t, fk, ekScalar(t), adoptedEpoch.Add(time.Hour)).key
	if len(k.OpenPGP.Value()) < 4<<10 {
		t.Fatalf("the block has %d bytes: the long user ID is not in it", len(k.OpenPGP.Value()))
	}
	file, err := SealEncryptionKey([]byte(testPass), k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenEncryptionKey([]byte(testPass), file, ekAny)
	if err != nil || !SameEncryptionKey(got, k) {
		t.Fatalf("open: %v", err)
	}
}

// A block that is said to fit is one whose content [SealEncryptionKey] takes: the frame beside the block and its line
// ends are under what [EncryptionKeyBlockFits] leaves for them, and the bound holds the largest block it says yes to.
func TestTheSizeOfABlockThatFitsInABackup(t *testing.T) {
	fk, err := openpgp.ReadForeignKey(adoptedNamed(t, "rsa4096").export(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fk.Wipe)
	k := ekMake(t, fk, ekScalar(t), adoptedEpoch.Add(time.Hour)).key
	k.Generation = 1<<53 - 1
	data, err := k.encode()
	if err != nil {
		t.Fatal(err)
	}
	block := len(k.OpenPGP.Value())
	if beside := len(data) - block; beside > block/64+8+encryptionKeyFrame {
		t.Errorf("the content has %d bytes beside the block of %d", beside, block)
	}
	largest := 0
	for EncryptionKeyBlockFits(largest + 1) {
		largest++
	}
	if largest < 11<<10 || largest+largest/65+len(data)-block-block/65 > maxEncryptionKeyContent {
		t.Errorf("the largest block that fits has %d bytes", largest)
	}
	if EncryptionKeyBlockFits(-1) || EncryptionKeyBlockFits(maxEncryptionKeyContent) || !EncryptionKeyBlockFits(block) {
		t.Error("the answer for a block that cannot fit, or for this one")
	}
}

func TestAWrongPassphraseAndADamagedBackupAreToldApart(t *testing.T) {
	lowWork(t)
	k := ekMake(t, adFresh(t, "ed25519"), ekScalar(t), ekCreated).key
	words := append(ekWords(k), testPass2)
	file, err := SealEncryptionKey([]byte(testPass), k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenEncryptionKey([]byte(testPass2), file, ekAny)
	wantRefusal(t, err, ErrWrongPassphrase, "passphrase-wrong", words...)
	if got != nil || errors.Is(err, ErrBackupFile) {
		t.Errorf("a wrong passphrase reads as a damaged file: %v", err)
	}
	_, err = OpenEncryptionKey([]byte("short"), file, ekAny)
	wantRefusal(t, err, ErrPassphrase, "passphrase")
	if _, err := OpenEncryptionKey([]byte(testPass), file, nil); !errors.Is(err, ErrParams) {
		t.Errorf("nil check: %v", err)
	}
	for name, bad := range map[string][]byte{
		"cut": file[:len(file)-1], "longer": append(bytes.Clone(file), 0), "empty": nil,
		"a changed last byte": append(bytes.Clone(file[:len(file)-1]), file[len(file)-1]^1),
	} {
		ekRefused(t, name, bad, words)
	}
	// A file whose header is right: only the limit refuses it.
	long := sealedOf(t, strings.Repeat("a", MaxEncryptionKeyFileSize))
	for _, err := range []error{CheckEncryptionKeyFile(long), func() error {
		_, err := OpenEncryptionKey([]byte(testPass), long, ekAny)
		return err
	}()} {
		if !errors.Is(err, ErrBackupFile) || !strings.Contains(err.Error(), "the file is longer than 16384 bytes") {
			t.Errorf("a long file: %v", err)
		}
	}
	// A header of two stanzas is refused before a passphrase is asked.
	head, tail, _ := bytes.Cut(file, []byte("\n--- "))
	_, stanza, _ := bytes.Cut(head, []byte("\n"))
	two := bytes.Join([][]byte{head, []byte("\n"), stanza, []byte("\n--- "), tail}, nil)
	if err := CheckEncryptionKeyFile(two); !errors.Is(err, ErrBackupFile) {
		t.Errorf("two stanzas: %v", err)
	}
}

func TestABackupAndTheSecretsOfACardAreNotTakenForEachOther(t *testing.T) {
	lowWork(t)
	k := ekMake(t, adFresh(t, "ed25519"), ekScalar(t), ekCreated).key
	backup, err := SealEncryptionKey([]byte(testPass), k)
	if err != nil {
		t.Fatal(err)
	}
	card, err := SealCardSecrets([]byte(testPass), testSecrets())
	if err != nil {
		t.Fatal(err)
	}
	ekRefused(t, "the sealed file of a card", card, []string{testPIN})
	secrets, err := OpenCardSecrets([]byte(testPass), backup, anyCard)
	if secrets != nil {
		t.Fatal("a backup opened as the secrets of a card")
	}
	wantRefusal(t, err, ErrSealedFile, "sealed-secret-wrong", ekWords(k)...)
}

func TestTheCheckOfTheCallerHoldsTheBackupToItsKey(t *testing.T) {
	lowWork(t)
	k := ekMake(t, adFresh(t, "ed25519"), ekScalar(t), ekCreated).key
	file, err := SealEncryptionKey([]byte(testPass), k)
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func(*EncryptionKey) error{
		"another primary":    EncryptionKeyOf(k.Fingerprint, k.Fingerprint, 1),
		"another subkey":     EncryptionKeyOf(k.Primary, k.Primary, 1),
		"another generation": EncryptionKeyOf(k.Primary, k.Fingerprint, 2),
	} {
		got, err := OpenEncryptionKey([]byte(testPass), file, check)
		if got != nil || !errors.Is(err, ErrBackupFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	mine := errors.New("mine")
	var seen *EncryptionKey
	got, err := OpenEncryptionKey([]byte(testPass), file, func(c *EncryptionKey) error { seen = c; return mine })
	if got != nil || !errors.Is(err, mine) {
		t.Fatal(err)
	}
	if !bytes.Equal(seen.SecretKey.Value(), make([]byte, 32)) || bytes.Contains(seen.OpenPGP.Value(), []byte("PRIVATE")) {
		t.Error("the refused content was not wiped")
	}
}

func TestSameEncryptionKeySeesEveryMember(t *testing.T) {
	one := func() *EncryptionKey {
		return &EncryptionKey{Primary: "p", Fingerprint: "f", Created: ekCreated, Generation: 1, Ceremony: "c",
			SecretKey: NewKeySecret([]byte("scalar")), OpenPGP: NewKeySecret([]byte("block"))}
	}
	if !SameEncryptionKey(one(), one()) {
		t.Fatal("two equal contents differ")
	}
	if SameEncryptionKey(nil, one()) || SameEncryptionKey(one(), nil) || SameEncryptionKey(nil, nil) {
		t.Error("a nil content is equal to something")
	}
	for name, change := range map[string]func(*EncryptionKey){
		"primary":     func(k *EncryptionKey) { k.Primary = "q" },
		"fingerprint": func(k *EncryptionKey) { k.Fingerprint = "g" },
		"created":     func(k *EncryptionKey) { k.Created = k.Created.Add(time.Second) },
		"generation":  func(k *EncryptionKey) { k.Generation = 2 },
		"ceremony":    func(k *EncryptionKey) { k.Ceremony = "d" },
		"secret key":  func(k *EncryptionKey) { k.SecretKey.Value()[5] = 'R' },
		"block":       func(k *EncryptionKey) { k.OpenPGP.Value()[4] = 'K' },
		"shorter":     func(k *EncryptionKey) { k.OpenPGP = NewKeySecret([]byte("bloc")) },
	} {
		k := one()
		change(k)
		if SameEncryptionKey(one(), k) || SameEncryptionKey(k, one()) {
			t.Errorf("%s: not seen", name)
		}
	}
}

func TestNoVerbOfTheFormatterShowsASecretOfABackup(t *testing.T) {
	k := ekMake(t, adFresh(t, "ed25519"), ekScalar(t), ekCreated).key
	s, block := k.SecretKey.Value(), k.OpenPGP.Value()
	forms := append(ekWords(k), "PRIVATE KEY", hex.EncodeToString(block[:12]),
		strings.Trim(fmt.Sprintf("%v", block[:8]), "[]"), strings.Trim(fmt.Sprintf("%#v", s[:4]), "[]byte{}"))
	// An unexported field: fmt cannot call Format there.
	type holder struct {
		k EncryptionKey
		s KeySecret
		p *EncryptionKey
	}
	h := holder{k: *k, s: k.SecretKey, p: k}
	for _, v := range []any{k, *k, k.SecretKey, &k.OpenPGP, h, &h} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%p"} {
			ekNoSecret(t, fmt.Sprintf("%s of %T", verb, v), fmt.Sprintf(verb, v), forms)
		}
	}
}

func TestTheNameOfABackupFitsItsBytes(t *testing.T) {
	file := []byte("some bytes")
	sum := sha256.Sum256(file)
	fp := "0123456789abcdef0123456789abcdef01234567"
	digest := hex.EncodeToString(sum[:4])
	path, err := EncryptionKeyPath(fp, file)
	if err != nil || path != "sealed/encryption/"+fp+"-"+digest+".age" {
		t.Fatalf("%q %v", path, err)
	}
	if got, err := CheckEncryptionKeyPath(path, file); err != nil || got != fp {
		t.Fatalf("%q %v", got, err)
	}
	for name, bad := range map[string]string{"short": fp[1:], "long": fp + "00", "capitals": strings.ToUpper(fp), "a path": "../" + fp[3:]} {
		if _, err := EncryptionKeyPath(bad, file); !errors.Is(err, ErrParams) {
			t.Errorf("a fingerprint, %s: %v", name, err)
		}
		if _, err := CheckEncryptionKeyPath("sealed/encryption/"+bad+"-"+digest+".age", file); !errors.Is(err, ErrBackupFile) {
			t.Errorf("a name, %s: %v", name, err)
		}
	}
	for name, bad := range map[string][]byte{"empty": nil, "long": make([]byte, MaxEncryptionKeyFileSize+1)} {
		if _, err := EncryptionKeyPath(fp, bad); !errors.Is(err, ErrBackupFile) {
			t.Errorf("a file, %s: %v", name, err)
		}
	}
	for name, bad := range map[string]string{
		"other bytes":   "sealed/encryption/" + fp + "-00000000.age",
		"other folder":  "sealed/cards/" + fp + "-" + digest + ".age",
		"no extension":  "sealed/encryption/" + fp + "-" + digest,
		"no hyphen":     "sealed/encryption/" + fp + "_" + digest + ".age",
		"upper digest":  "sealed/encryption/" + fp + "-" + strings.ToUpper(digest) + ".age",
		"too short":     "sealed/encryption/a.age",
		"longer digest": "sealed/encryption/" + fp + "-" + digest + "0.age",
	} {
		if _, err := CheckEncryptionKeyPath(bad, file); !errors.Is(err, ErrBackupFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The way by hand with gpg: the block of a backup that was opened, imported in a new home, decrypts a message that was
// encrypted to the certificate. The home has no card daemon (verifier.NewGPGHome).
func TestGpgDecryptsWithTheBlockOfABackup(t *testing.T) {
	lowWork(t)
	now := time.Now().UTC().Truncate(time.Second)
	// The key of the fixtures is of a fixed past time; the subkey must not have ended.
	kit := ekMake(t, adFresh(t, "ed25519"), ekScalar(t), now.Add(-2*time.Hour))
	file, err := SealEncryptionKey([]byte(testPass), kit.key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := OpenEncryptionKey([]byte(testPass), file, ekAny)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()

	home := verifier.NewGPGHome(t)
	run := func(stdin []byte, args ...string) []byte {
		t.Helper()
		out, status, err := home.Run(stdin, args...)
		if err != nil {
			t.Fatalf("gpg %v: %v: %q", args, err, status)
		}
		return out
	}
	message := []byte("mail for the person\n")
	run(kit.cert, "--import")
	sealed := run(message, "--trust-model", "always", "--recipient", k.Fingerprint+"!", "--encrypt")
	if _, _, err := home.Run(sealed, "--decrypt"); err == nil {
		t.Fatal("a home with the certificate alone decrypts")
	}
	run(k.OpenPGP.Value(), "--import")
	if plain := run(sealed, "--decrypt"); !bytes.Equal(plain, message) {
		t.Fatalf("decrypt = %q", plain)
	}
}
