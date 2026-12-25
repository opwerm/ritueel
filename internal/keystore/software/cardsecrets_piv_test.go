package software

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

// A made-up PUK and management key of the forms of the generators.
const (
	testPUK           = "wxyz2345"
	testManagementKey = "00112233445566778899aabbccddeeff0123456789abcdef"
)

const (
	testPUKEntry = `{"application":"piv","name":"puk","value":"` + testPUK + `"}`
	testKeyEntry = `{"application":"piv","name":"management-key","value":"` + testManagementKey + `"}`
	testContent2 = `{"card":"root-a","ceremony":"2026-01-02-apply","generation":1,"secrets":[` +
		testPUKEntry + "," + testKeyEntry + `],"serial":"123","type":"card-secrets","version":2}`
)

func testPIVSecrets() *CardSecrets {
	return &CardSecrets{Card: "root-a", Serial: "123", Generation: 1, Ceremony: "2026-01-02-apply",
		Secrets: []CardSecret{
			NewCardSecret(ApplicationPIV, SecretPUK, []byte(testPUK)),
			NewCardSecret(ApplicationPIV, SecretManagementKey, []byte(testManagementKey)),
		}}
}

func wantPIVRefusal(t *testing.T, err error) {
	t.Helper()
	wantRefusal(t, err, ErrSealedFile, "sealed-secret-wrong", testPIN, testPUK, testManagementKey, testPass)
}

func TestASealedFileOfARootCardOpensAgainAndHoldsTheCanonicalContent(t *testing.T) {
	lowWork(t)
	file, err := SealCardSecrets([]byte(testPass), testPIVSecrets())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte(testPUK)) || bytes.Contains(file, []byte(testManagementKey)) {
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
	if err != nil || string(plain) != testContent2 {
		t.Fatalf("%v: %s", err, plain)
	}
	c, err := OpenPIVCardSecrets([]byte(testPass), file, SecretsOfCard("root-a", "123", 1))
	if err != nil {
		t.Fatal(err)
	}
	puk, okPUK := c.Secret(ApplicationPIV, SecretPUK)
	key, okKey := c.Secret(ApplicationPIV, SecretManagementKey)
	if !okPUK || !okKey || string(puk) != testPUK || string(key) != testManagementKey || !SameCardSecrets(c, testPIVSecrets()) {
		t.Fatal("another content")
	}
	c.Wipe()
	if !bytes.Equal(puk, make([]byte, len(testPUK))) || !bytes.Equal(key, make([]byte, len(testManagementKey))) {
		t.Error("Wipe left a value")
	}
}

func TestEachReaderRefusesTheContentOfTheOtherApplication(t *testing.T) {
	lowWork(t)
	c, err := OpenCardSecrets([]byte(testPass), sealedOf(t, testContent2), anyCard)
	if c != nil {
		t.Error("the reader of OpenPGP took the secrets of PIV")
	}
	wantPIVRefusal(t, err)
	c, err = OpenPIVCardSecrets([]byte(testPass), sealedOf(t, testContent), anyCard)
	if c != nil {
		t.Error("the reader of PIV took the secrets of OpenPGP")
	}
	wantPIVRefusal(t, err)
	_, err = OpenPIVCardSecrets([]byte(testPass2), sealedOf(t, testContent2), anyCard)
	wantRefusal(t, err, ErrWrongPassphrase, "passphrase-wrong", testPUK, testManagementKey, testPass, testPass2)
	if _, err = OpenPIVCardSecrets([]byte(testPass), sealedOf(t, testContent2), nil); !errors.Is(err, ErrParams) {
		t.Errorf("nil check: %v", err)
	}
}

func TestEveryContentThatIsNotExactlyOfVersion2IsRefused(t *testing.T) {
	lowWork(t)
	swap := func(old, replacement string) string {
		if !strings.Contains(testContent2, old) {
			t.Fatalf("the content has no %s", old)
		}
		return strings.Replace(testContent2, old, replacement, 1)
	}
	pinEntry := `{"application":"openpgp","name":"admin-pin","value":"` + testPIN + `"}`
	both := testPUKEntry + "," + testKeyEntry
	for name, content := range map[string]string{
		"not canonical":        swap(`{"card"`, `{ "card"`),
		"version 1":            swap(`"version":2`, `"version":1`),
		"version 3":            swap(`"version":2`, `"version":3`),
		"no version":           swap(`,"version":2`, ``),
		"another type":         swap(`"type":"card-secrets"`, `"type":"card"`),
		"unknown member":       swap(`"serial":"123"`, `"serial":"123","spare":1`),
		"no PUK":               swap(testPUKEntry+",", ``),
		"no management key":    swap(","+testKeyEntry, ``),
		"no secrets":           swap(both, ``),
		"a third secret":       swap(both, both+","+testPUKEntry),
		"PUK twice":            swap(testKeyEntry, testPUKEntry),
		"key twice":            swap(testPUKEntry, testKeyEntry),
		"another order":        swap(both, testKeyEntry+","+testPUKEntry),
		"an Admin PIN beside":  swap(testKeyEntry, pinEntry),
		"an Admin PIN alone":   swap(both, pinEntry),
		"PUK of openpgp":       swap(`"application":"piv","name":"puk"`, `"application":"openpgp","name":"puk"`),
		"key of openpgp":       swap(`"application":"piv","name":"management-key"`, `"application":"openpgp","name":"management-key"`),
		"unknown application":  swap(`"application":"piv","name":"puk"`, `"application":"fido","name":"puk"`),
		"unknown name":         swap(`"name":"puk"`, `"name":"pin"`),
		"empty PUK":            swap(testPUK, ``),
		"short PUK":            swap(testPUK, testPUK[1:]),
		"long PUK":             swap(testPUK, testPUK+"a"),
		"factory PUK":          swap(testPUK, "12345678"),
		"PUK of one character": swap(testPUK, "aaaaaaaa"),
		"a capital in the PUK": swap(testPUK, "W"+testPUK[1:]),
		"empty key":            swap(testManagementKey, ``),
		"short key":            swap(testManagementKey, testManagementKey[2:]),
		"odd key":              swap(testManagementKey, testManagementKey[1:]),
		"long key":             swap(testManagementKey, testManagementKey+"00"),
		"key in capitals":      swap(testManagementKey, strings.ToUpper(testManagementKey)),
		"key not of hex":       swap(testManagementKey, "g"+testManagementKey[1:]),
		"factory key":          swap(testManagementKey, strings.Repeat("0102030405060708", 3)),
		"key of one byte":      swap(testManagementKey, strings.Repeat("a5", 24)),
		"key of zeros":         swap(testManagementKey, strings.Repeat("0", 48)),
		"null key":             swap(`"`+testManagementKey+`"`, `null`),
	} {
		t.Run(name, func(t *testing.T) {
			c, err := OpenPIVCardSecrets([]byte(testPass), sealedOf(t, content), anyCard)
			if c != nil || err == nil {
				t.Fatal("opened")
			}
			wantPIVRefusal(t, err)
		})
	}
}

func TestSealRefusesContentOfARootCardThatOpenWouldRefuse(t *testing.T) {
	lowWork(t)
	for name, change := range map[string]func(*CardSecrets){
		"PUK alone":     func(c *CardSecrets) { c.Secrets = c.Secrets[:1] },
		"key alone":     func(c *CardSecrets) { c.Secrets = c.Secrets[1:] },
		"another order": func(c *CardSecrets) { c.Secrets[0], c.Secrets[1] = c.Secrets[1], c.Secrets[0] },
		"mixed": func(c *CardSecrets) {
			c.Secrets[1] = NewCardSecret(ApplicationOpenPGP, SecretAdminPIN, []byte(testPIN))
		},
		"both applications": func(c *CardSecrets) {
			c.Secrets = append(c.Secrets, testSecrets().Secrets...)
		},
		"unknown application": func(c *CardSecrets) { c.Secrets[0].Application = "fido" },
		"factory PUK": func(c *CardSecrets) {
			c.Secrets[0] = NewCardSecret(ApplicationPIV, SecretPUK, []byte("12345678"))
		},
		"factory key": func(c *CardSecrets) {
			c.Secrets[1] = NewCardSecret(ApplicationPIV, SecretManagementKey, []byte(hex.EncodeToString(factoryManagementKey)))
		},
		"key of bytes": func(c *CardSecrets) {
			c.Secrets[1] = NewCardSecret(ApplicationPIV, SecretManagementKey, []byte(testManagementKey[:24]))
		},
	} {
		c := testPIVSecrets()
		change(c)
		file, err := SealCardSecrets([]byte(testPass), c)
		if file != nil || !errors.Is(err, ErrSealedFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestThePUKIsOfTheAlphabetWithNoBias(t *testing.T) {
	// Every value of a byte once, in PUKs of 8: each character comes 8 times.
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	random := bytes.NewReader(all)
	var out []byte
	for range len(all) / PUKLength {
		puk, err := GeneratePUK(random)
		if err != nil || !isPUK(puk) || len(puk) != 8 {
			t.Fatalf("%v", err)
		}
		out = append(out, puk...)
	}
	for _, ch := range []byte(pinAlphabet) {
		if n := bytes.Count(out, []byte{ch}); n != 8 {
			t.Errorf("%c comes %d times", ch, n)
		}
	}
	a, err := GeneratePUK(nil)
	if err != nil || !isPUK(a) {
		t.Fatal(err)
	}
	b, err := GeneratePUK(nil)
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("two equal PUKs", err)
	}
	if puk, err := GeneratePUK(bytes.NewReader(all[:PUKLength-1])); puk != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a short source: %v", err)
	}
	if puk, err := GeneratePUK(bytes.NewReader(make([]byte, PUKLength))); puk != nil || !errors.Is(err, ErrParams) {
		t.Errorf("a source of zeros: %v", err)
	}
}

func TestTheManagementKeyOfAContentIsItsBytes(t *testing.T) {
	c := testPIVSecrets()
	key, err := c.ManagementKey()
	if err != nil || len(key) != 24 || hex.EncodeToString(key) != testManagementKey {
		t.Fatalf("%v: %d bytes", err, len(key))
	}
	clear(key)
	if text, ok := c.Secret(ApplicationPIV, SecretManagementKey); !ok || string(text) != testManagementKey {
		t.Error("the result is not a copy")
	}
	broken := testPIVSecrets()
	broken.Secrets[1] = NewCardSecret(ApplicationPIV, SecretManagementKey, []byte(testManagementKey[1:]))
	wiped := testPIVSecrets()
	wiped.Wipe()
	for name, c := range map[string]*CardSecrets{"openpgp": testSecrets(), "none": {}, "broken": broken, "wiped": wiped} {
		if key, err := c.ManagementKey(); key != nil || !errors.Is(err, ErrParams) || strings.Contains(err.Error(), testManagementKey[1:]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheManagementKeyIsTheHexOfTheBytesOfTheSource(t *testing.T) {
	source := []byte("abcdefghijklmnopqrstuvwxyz")
	key, err := GenerateManagementKey(bytes.NewReader(source))
	if err != nil || string(key) != hex.EncodeToString(source[:24]) || !isManagementKey(key) {
		t.Fatalf("%v: %s", err, key)
	}
	a, err := GenerateManagementKey(nil)
	if err != nil || !isManagementKey(a) || len(a) != 48 {
		t.Fatal(err)
	}
	b, err := GenerateManagementKey(nil)
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("two equal keys", err)
	}
	if key, err := GenerateManagementKey(bytes.NewReader(source[:23])); key != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a short source: %v", err)
	}
	for name, weak := range map[string][]byte{
		"the factory key": bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3),
		"zeros":           make([]byte, 24),
		"one byte":        bytes.Repeat([]byte{0xA5}, 24),
	} {
		if key, err := GenerateManagementKey(bytes.NewReader(weak)); key != nil || !errors.Is(err, ErrParams) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzParseCardSecrets reads any bytes as the content of each application. What is taken is
// written again as the same bytes, and holds the secrets of that application only.
func FuzzParseCardSecrets(f *testing.F) {
	for _, seed := range []string{testContent, testContent2,
		strings.Replace(testContent, `"version":1`, `"version":2`, 1),
		strings.Replace(testContent2, `"version":2`, `"version":1`, 1),
		strings.Replace(testContent2, testPUKEntry+",", "", 1),
		strings.Replace(testContent2, testManagementKey, strings.Repeat("0", 48), 1),
		strings.Replace(testContent2, `"secrets":[`+testPUKEntry+","+testKeyEntry+`]`, `"secrets":null`, 1),
		`{}`, `{"version":2}`, ``} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, application := range []string{ApplicationOpenPGP, ApplicationPIV} {
			c, err := parseCardSecrets(application, data)
			if err != nil {
				if c != nil || !errors.Is(err, ErrSealedFile) {
					t.Fatalf("%s: %v", application, err)
				}
				continue
			}
			for _, s := range c.Secrets {
				if s.Application != application {
					t.Fatalf("%s: a secret of another application is taken", application)
				}
			}
			again, err := c.encode()
			if err != nil || !bytes.Equal(again, data) {
				t.Fatalf("%s: what is taken is not written as the same bytes: %v", application, err)
			}
		}
	})
}
