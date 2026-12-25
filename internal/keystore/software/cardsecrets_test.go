package software

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

// A made-up PIN of the form of the generator.
const testPIN = "qwertyuipasdfghjkzxcvbnm"

const testContent = `{"card":"daily","ceremony":"2026-01-02-apply","generation":1,"secrets":[{"application":"openpgp","name":"admin-pin","value":"` +
	testPIN + `"}],"serial":"123","type":"card-secrets","version":1}`

func testSecrets() *CardSecrets {
	return &CardSecrets{Card: "daily", Serial: "123", Generation: 1, Ceremony: "2026-01-02-apply",
		Secrets: []CardSecret{NewCardSecret(ApplicationOpenPGP, SecretAdminPIN, []byte(testPIN))}}
}

func anyCard(*CardSecrets) error { return nil }

func sealedOf(t *testing.T, content string) []byte {
	t.Helper()
	file, err := sealScrypt([]byte(testPass), []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func wantSealedRefusal(t *testing.T, err error) {
	t.Helper()
	wantRefusal(t, err, ErrSealedFile, "sealed-secret-wrong", testPIN, testPass)
}

func TestASealedFileOpensAgainAndHoldsTheCanonicalContent(t *testing.T) {
	lowWork(t)
	file, err := SealCardSecrets([]byte(testPass), testSecrets())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte(testPIN)) {
		t.Fatal("the PIN is in the file")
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
	if err != nil || string(plain) != testContent {
		t.Fatalf("%v: %s", err, plain)
	}
	c, err := OpenCardSecrets([]byte(testPass), file, SecretsOfCard("daily", "0123", 1))
	if err != nil {
		t.Fatal(err)
	}
	pin, ok := c.Secret(ApplicationOpenPGP, SecretAdminPIN)
	if !ok || string(pin) != testPIN || c.Card != "daily" || c.Serial != "123" || c.Generation != 1 || c.Ceremony != "2026-01-02-apply" {
		t.Fatalf("another content: %q %q %d %q %t", c.Card, c.Serial, c.Generation, c.Ceremony, ok)
	}
	if _, ok := c.Secret("piv", "puk"); ok {
		t.Error("a secret that is not there")
	}
	c.Wipe()
	if !bytes.Equal(pin, make([]byte, len(testPIN))) {
		t.Error("Wipe left the value")
	}
}

func TestAWrongOrBadPassphraseDoesNotSealOrOpen(t *testing.T) {
	lowWork(t)
	file := sealedOf(t, testContent)
	_, err := OpenCardSecrets([]byte(testPass2), file, anyCard)
	wantRefusal(t, err, ErrWrongPassphrase, "passphrase-wrong", testPIN, testPass, testPass2)
	if strings.Contains(err.Error(), "key file") {
		t.Errorf("the words speak of a key file: %v", err)
	}
	_, err = OpenCardSecrets([]byte("short"), sealedOf(t, testContent), anyCard)
	wantRefusal(t, err, ErrPassphrase, "passphrase")
	_, err = SealCardSecrets([]byte("fourteen chars"), testSecrets())
	wantRefusal(t, err, ErrPassphrase, "passphrase")
	if _, err = SealCardSecrets([]byte(testPass), nil); !errors.Is(err, ErrParams) {
		t.Errorf("nil content: %v", err)
	}
	if _, err = OpenCardSecrets([]byte(testPass), file, nil); !errors.Is(err, ErrParams) {
		t.Errorf("nil check: %v", err)
	}
}

func TestEveryContentThatIsNotExactlyOfTheVersionIsRefused(t *testing.T) {
	lowWork(t)
	secret := `{"application":"openpgp","name":"admin-pin","value":"` + testPIN + `"}`
	swap := func(old, replacement string) string {
		if !strings.Contains(testContent, old) {
			t.Fatalf("the content has no %s", old)
		}
		return strings.Replace(testContent, old, replacement, 1)
	}
	for name, content := range map[string]string{
		"not JSON":              "x" + testPIN,
		"cut":                   testContent[:len(testContent)-1],
		"not canonical":         swap(`{"card"`, `{ "card"`),
		"a line feed at end":    testContent + "\n",
		"unknown member":        swap(`"serial":"123"`, `"serial":"123","spare":1`),
		"unknown in a secret":   swap(`"name":"admin-pin",`, `"name":"admin-pin","spare":1,`),
		"repeated member":       swap(`"serial":"123"`, `"serial":"123","serial":"123"`),
		"no version":            swap(`,"version":1`, ``),
		"another version":       swap(`"version":1`, `"version":2`),
		"version of text":       swap(`"version":1`, `"version":"1"`),
		"no type":               swap(`"type":"card-secrets",`, ``),
		"another type":          swap(`"type":"card-secrets"`, `"type":"card-secret"`),
		"no card":               swap(`"card":"daily",`, ``),
		"bad card":              swap(`"card":"daily"`, `"card":"Daily"`),
		"no serial":             swap(`"serial":"123",`, ``),
		"bad serial":            swap(`"serial":"123"`, `"serial":"12a"`),
		"serial of a number":    swap(`"serial":"123"`, `"serial":123`),
		"no generation":         swap(`"generation":1,`, ``),
		"generation zero":       swap(`"generation":1`, `"generation":0`),
		"generation below zero": swap(`"generation":1`, `"generation":-1`),
		"no ceremony":           swap(`"ceremony":"2026-01-02-apply",`, ``),
		"bad ceremony":          swap(`"ceremony":"2026-01-02-apply"`, `"ceremony":"a/b"`),
		"no secrets":            swap(`"secrets":[`+secret+`],`, ``),
		"empty secrets":         swap(`[`+secret+`]`, `[]`),
		"secrets not a list":    swap(`[`+secret+`]`, secret),
		"twice":                 swap(secret, secret+","+secret),
		"another application":   swap(`"application":"openpgp"`, `"application":"piv"`),
		"another name":          swap(`"name":"admin-pin"`, `"name":"puk"`),
		"no application":        swap(`"application":"openpgp",`, ``),
		"no value":              swap(`,"value":"`+testPIN+`"`, ``),
		"empty value":           swap(testPIN, ``),
		"short value":           swap(testPIN, testPIN[1:]),
		"long value":            swap(testPIN, testPIN+"a"),
		"a letter l":            swap(testPIN, "l"+testPIN[1:]),
		"a capital":             swap(testPIN, "Q"+testPIN[1:]),
		"null secrets":          swap(`[`+secret+`]`, `null`),
		"null card":             swap(`"card":"daily"`, `"card":null`),
		"null value":            swap(`"`+testPIN+`"`, `null`),
		"version 1.0":           swap(`"version":1`, `"version":1.0`),
		"version 1e0":           swap(`"version":1`, `"version":1e0`),
		"generation 1.0":        swap(`"generation":1`, `"generation":1.0`),
		"generation 1e0":        swap(`"generation":1`, `"generation":1e0`),
		"generation above 2^53": swap(`"generation":1`, `"generation":9007199254740992`),
		"member in other case":  swap(`"card"`, `"Card"`),
		"too long":              swap(`"serial":"123"`, `"serial":"`+strings.Repeat("1", maxCardSecretsContent)+`"`),
	} {
		c, err := OpenCardSecrets([]byte(testPass), sealedOf(t, content), anyCard)
		if c != nil || err == nil {
			t.Errorf("%s: opened", name)
			continue
		}
		t.Run(name, func(t *testing.T) { wantSealedRefusal(t, err) })
	}
}

func TestSealRefusesContentThatOpenWouldRefuse(t *testing.T) {
	lowWork(t)
	for name, change := range map[string]func(*CardSecrets){
		"card":       func(c *CardSecrets) { c.Card = "" },
		"serial":     func(c *CardSecrets) { c.Serial = "" },
		"generation": func(c *CardSecrets) { c.Generation = 0 },
		"ceremony":   func(c *CardSecrets) { c.Ceremony = "" },
		"no secret":  func(c *CardSecrets) { c.Secrets = nil },
		"zero value": func(c *CardSecrets) {
			c.Secrets = []CardSecret{{Application: ApplicationOpenPGP, Name: SecretAdminPIN}}
		},
		"twice": func(c *CardSecrets) { c.Secrets = append(c.Secrets, c.Secrets[0]) },
	} {
		c := testSecrets()
		change(c)
		file, err := SealCardSecrets([]byte(testPass), c)
		if file != nil || !errors.Is(err, ErrSealedFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAChangedByteAnywhereIsRefused(t *testing.T) {
	lowWork(t)
	file := sealedOf(t, testContent)
	for i := range file {
		bad := bytes.Clone(file)
		bad[i] ^= 1
		c, err := OpenCardSecrets([]byte(testPass), bad, anyCard)
		if c != nil || (!errors.Is(err, ErrSealedFile) && !errors.Is(err, ErrWrongPassphrase)) {
			t.Fatalf("byte %d: %v", i, err)
		}
	}
	for name, bad := range map[string][]byte{"cut": file[:len(file)-1], "longer": append(bytes.Clone(file), 0), "empty": nil} {
		if _, err := OpenCardSecrets([]byte(testPass), bad, anyCard); !errors.Is(err, ErrSealedFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAHostileHeaderIsRefusedBeforeAPassphrase(t *testing.T) {
	lowWork(t)
	file := sealedOf(t, testContent)
	if err := CheckCardSecretsFile(file); err != nil {
		t.Fatal(err)
	}
	head, tail, ok := bytes.Cut(file, []byte("\n--- "))
	if !ok {
		t.Fatal("no header")
	}
	_, stanza, ok := bytes.Cut(head, []byte("\n"))
	if !ok {
		t.Fatal("no stanza")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var other bytes.Buffer
	w, err := age.Encrypt(&other, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, testContent); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"two stanzas":       bytes.Join([][]byte{head, []byte("\n"), stanza, []byte("\n--- "), tail}, nil),
		"another recipient": other.Bytes(),
		"a huge factor":     bytes.Replace(file, []byte(" 10\n"), []byte(" 30\n"), 1),
	} {
		if bytes.Equal(bad, file) {
			t.Fatalf("%s: nothing was changed", name)
		}
		wantSealedRefusal(t, CheckCardSecretsFile(bad))
		_, err := OpenCardSecrets([]byte(testPass), bad, anyCard)
		wantSealedRefusal(t, err)
	}
}

func TestASealedFileOverTheSizeLimitIsRefused(t *testing.T) {
	lowWork(t)
	// A file whose header is right: only the limit refuses it here.
	long := sealedOf(t, strings.Repeat("a", MaxCardSecretsFileSize))
	// The words tell the limit from the refusal of the content inside.
	_, err := OpenCardSecrets([]byte(testPass), long, anyCard)
	wantSealedRefusal(t, err)
	if !strings.Contains(err.Error(), "the file is longer than 16384 bytes") {
		t.Errorf("another refusal: %v", err)
	}
	wantSealedRefusal(t, CheckCardSecretsFile(long))
	_, err = CardSecretsPath("daily", long)
	wantSealedRefusal(t, err)
}

func TestSameCardSecretsSeesEveryMember(t *testing.T) {
	two := func() *CardSecrets {
		c := testSecrets()
		c.Secrets = append(c.Secrets, NewCardSecret("piv", "puk", []byte("12345678")))
		return c
	}
	if !SameCardSecrets(two(), two()) {
		t.Fatal("two equal contents differ")
	}
	if SameCardSecrets(nil, two()) || SameCardSecrets(two(), nil) || SameCardSecrets(nil, nil) {
		t.Error("a nil content is equal to something")
	}
	for name, change := range map[string]func(*CardSecrets){
		"card":        func(c *CardSecrets) { c.Card = "spare" },
		"serial":      func(c *CardSecrets) { c.Serial = "0123" },
		"generation":  func(c *CardSecrets) { c.Generation = 2 },
		"ceremony":    func(c *CardSecrets) { c.Ceremony = "other" },
		"fewer":       func(c *CardSecrets) { c.Secrets = c.Secrets[:1] },
		"order":       func(c *CardSecrets) { c.Secrets[0], c.Secrets[1] = c.Secrets[1], c.Secrets[0] },
		"application": func(c *CardSecrets) { c.Secrets[1].Application = "openpgp" },
		"name":        func(c *CardSecrets) { c.Secrets[1].Name = "management-key" },
		"first value": func(c *CardSecrets) { c.Secrets[0].Value()[0] = 'a' },
		"last value":  func(c *CardSecrets) { c.Secrets[1].Value()[7] = '9' },
		"value length": func(c *CardSecrets) {
			c.Secrets[1] = NewCardSecret("piv", "puk", []byte("1234567"))
		},
	} {
		c := two()
		change(c)
		if SameCardSecrets(two(), c) || SameCardSecrets(c, two()) {
			t.Errorf("%s: not seen", name)
		}
	}
}

func TestTheCheckOfTheCallerTellsAnotherCardAndSerialApart(t *testing.T) {
	lowWork(t)
	file := sealedOf(t, testContent)
	for name, check := range map[string]func(*CardSecrets) error{
		"another card":       SecretsOfCard("spare", "123", 1),
		"another serial":     SecretsOfCard("daily", "124", 1),
		"no serial":          SecretsOfCard("daily", "", 1),
		"another generation": SecretsOfCard("daily", "123", 2),
		"generation zero":    SecretsOfCard("daily", "123", 0),
	} {
		c, err := OpenCardSecrets([]byte(testPass), file, check)
		if c != nil {
			t.Errorf("%s: opened", name)
		}
		wantSealedRefusal(t, err)
	}
	mine := errors.New("mine")
	var seen *CardSecrets
	_, err := OpenCardSecrets([]byte(testPass), file, func(c *CardSecrets) error { seen = c; return mine })
	if !errors.Is(err, mine) {
		t.Fatal(err)
	}
	if pin, _ := seen.Secret(ApplicationOpenPGP, SecretAdminPIN); !bytes.Equal(pin, make([]byte, len(testPIN))) {
		t.Error("the refused content was not wiped")
	}
}

func TestNoVerbOfTheFormatterShowsAValue(t *testing.T) {
	c := testSecrets()
	// An unexported field: fmt cannot call Format there.
	type holder struct {
		c CardSecrets
		s CardSecret
		l []CardSecret
		p *CardSecrets
	}
	h := holder{c: *c, s: c.Secrets[0], l: c.Secrets, p: c}
	forms := []string{testPIN, hex.EncodeToString([]byte(testPIN)), "113 119 101 114", "0x71, 0x77"}
	for _, v := range []any{c, *c, c.Secrets, c.Secrets[0], &c.Secrets[0], h, &h} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%p"} {
			text := fmt.Sprintf(verb, v)
			for _, f := range forms {
				if strings.Contains(strings.ToLower(text), strings.ToLower(f)) {
					t.Errorf("%s of %T shows the value: %s", verb, v, text)
				}
			}
		}
	}
}

func TestTheAdminPINIsOfTheAlphabetWithNoBias(t *testing.T) {
	if len(pinAlphabet) != 32 || AdminPINLength != 24 || strings.ContainsAny(pinAlphabet, "lo01") {
		t.Fatalf("alphabet %q, length %d", pinAlphabet, AdminPINLength)
	}
	for i := range pinAlphabet {
		if strings.IndexByte(pinAlphabet, pinAlphabet[i]) != i {
			t.Fatalf("%c stands twice", pinAlphabet[i])
		}
	}
	// Every value of a byte once, and 8 more: each character comes 8 times in the first 256.
	all := make([]byte, 11*AdminPINLength)
	for i := range all {
		all[i] = byte(i)
	}
	random := bytes.NewReader(all)
	var out []byte
	for range 11 {
		pin, err := GenerateAdminPIN(random)
		if err != nil || !isAdminPIN(pin) {
			t.Fatalf("%v", err)
		}
		out = append(out, pin...)
	}
	for _, ch := range []byte(pinAlphabet) {
		if n := bytes.Count(out[:256], []byte{ch}); n != 8 {
			t.Errorf("%c comes %d times", ch, n)
		}
	}
	a, err := GenerateAdminPIN(nil)
	if err != nil || !isAdminPIN(a) {
		t.Fatal(err)
	}
	b, err := GenerateAdminPIN(nil)
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("two equal PINs", err)
	}
	if pin, err := GenerateAdminPIN(bytes.NewReader(all[:AdminPINLength-1])); pin != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a short source: %v", err)
	}
}

func TestTheNameOfASealedFileFitsItsBytes(t *testing.T) {
	file := []byte("some bytes")
	sum := sha256.Sum256(file)
	path, err := CardSecretsPath("daily-2", file)
	if err != nil || path != "sealed/cards/daily-2-"+hex.EncodeToString(sum[:4])+".age" {
		t.Fatalf("%q %v", path, err)
	}
	if card, err := CheckCardSecretsPath(path, file); err != nil || card != "daily-2" {
		t.Fatalf("%q %v", card, err)
	}
	if _, err := CardSecretsPath("../x", file); !errors.Is(err, ErrParams) {
		t.Errorf("a bad card name: %v", err)
	}
	_, err = CardSecretsPath("daily", nil)
	wantSealedRefusal(t, err)
	digest := hex.EncodeToString(sum[:4])
	for name, bad := range map[string]string{
		"other bytes":   "sealed/cards/daily-2-00000000.age",
		"other folder":  "sealed/daily-2-" + digest + ".age",
		"no extension":  "sealed/cards/daily-2-" + digest,
		"no card":       "sealed/cards/-" + digest + ".age",
		"no hyphen":     "sealed/cards/daily" + digest + ".age",
		"bad card":      "sealed/cards/Daily-" + digest + ".age",
		"a sub-folder":  "sealed/cards/a/daily-" + digest + ".age",
		"short":         "sealed/cards/a.age",
		"upper digest":  "sealed/cards/daily-2-" + strings.ToUpper(digest) + ".age",
		"longer digest": "sealed/cards/daily-2-" + digest + "0.age",
	} {
		_, err := CheckCardSecretsPath(bad, file)
		if !errors.Is(err, ErrSealedFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = CheckCardSecretsPath(path, []byte("other bytes"))
	wantSealedRefusal(t, err)
}
