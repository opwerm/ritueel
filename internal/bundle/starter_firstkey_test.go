package bundle_test

import (
	"fmt"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/wanted"
)

// The starter files of a person who has no OpenPGP key yet, `new --template personal --no-earlier-key` (record 0027).

const goldenFirstKeyRoot = `# Your first two OpenPGP keys. ritueel makes each on a root card of its own.
version: 1
kind: openpgp
%sencryption: true                 # an encryption subkey on each day-to-day card
# revocation_reasons: [retired]  # more reasons to keep ready; compromised and superseded are always made
keys:
  # B is the key that you publish, and C is its standby, kept in another place.
  # "replaces: none" says that you have no OpenPGP key today. If you have one, make the bundle without --no-earlier-key.
  # Write your address of ritueel.yaml in user_ids of both keys.
  # Each card needs a file: want/cards/root-a.yaml and want/cards/root-b.yaml, with the lines version: 1,
  # serial: "the serial number of the card", kind: %s and applications: [piv].
  - {label: B, role: published, card: root-a, replaces: none, user_ids: [ada@example.com]}
  - {label: C, role: standby, card: root-b, user_ids: [ada@example.com]}
`

const goldenFirstKeyTestLines = `test: true                       # a TEST key: rehearsal cards only; set at birth, never changed
# Every user ID of a test key has a name that ends " (TEST ONLY)", here and in ritueel.yaml.
`

const goldenFirstKeySettings = `# The settings of this bundle. A person writes this file; ritueel never changes it.
version: 1
kind: personal
person:
  name: Ada Example              # your name; 1 to 64 characters
  address: ada@example.com       # your address; with the name it is the first user ID of your keys
policy:
  stores: [openpgp-card, piv]
  min_firmware: 5.7.4
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
`

func TestTheStarterOfAPersonWithNoKeyBeforeIsReadAsMeant(t *testing.T) {
	for _, tc := range []struct {
		test                  bool
		lines, cardKind, name string
	}{
		{false, "", "root", "Eve Example"},
		{true, goldenFirstKeyTestLines, "rehearsal", "Eve Example (TEST ONLY)"},
	} {
		files, err := bundle.Starter(bundle.StarterOptions{Template: bundle.TemplatePersonal, NoEarlierKey: true, TestRoot: tc.test, Now: personalNow})
		if err != nil {
			t.Fatal(err)
		}
		want := []starterWant{
			{"want/roots/openpgp.yaml", fmt.Sprintf(goldenFirstKeyRoot, tc.lines, tc.cardKind)},
			{"want/openpgp.yaml", goldenPersonalUserIDs}, {"ritueel.yaml", goldenFirstKeySettings},
		}
		if len(files) != len(want) {
			t.Fatalf("%d files, want %d", len(files), len(want))
		}
		for i, f := range files {
			if f.Path != want[i].path || string(f.Data) != want[i].text || f.SHA256 != sha256hex(f.Data) || !isPlainASCII(f.Data) {
				t.Errorf("test %v, file %d: %s\n%s", tc.test, i, f.Path, f.Data)
			}
		}
		// the example person is refused by name, and an address that only one of the two files has is refused too
		if _, err := wanted.ParseSettings(wanted.SettingsPath, files[2].Data); err == nil || !strings.Contains(err.Error(), "replace the example person with your name and address") {
			t.Errorf("the settings with the example person: %v", err)
		}
		settings, err := wanted.ParseSettings(wanted.SettingsPath, []byte(strings.NewReplacer("Ada Example", tc.name, "ada@example.com", "eve@example.com").Replace(string(files[2].Data))))
		if err != nil {
			t.Fatal(err)
		}
		ids, err := wanted.ParseUserIDs(files[1].Data)
		if err != nil {
			t.Fatal(err)
		}
		var cards []*wanted.Card
		for i, name := range []string{"root-a", "root-b"} {
			card, err := wanted.ParseCard(name, fmt.Appendf(nil, "version: 1\nserial: \"%d\"\nkind: %s\napplications: [piv]\n", 101+i, tc.cardKind))
			if err != nil {
				t.Fatal(err)
			}
			cards = append(cards, card)
		}
		for address, ok := range map[string]bool{"eve@example.com": true, "ada@example.com": false} {
			root, err := wanted.ParseRoot("openpgp", []byte(strings.ReplaceAll(string(files[0].Data), "ada@example.com", address)))
			if err != nil {
				t.Fatal(err)
			}
			if err := wanted.CheckPersonal(settings, []*wanted.Root{root}, nil, cards, ids, personalNow); (err == nil) != ok {
				t.Errorf("test %v, the address %s in the root file: %v", tc.test, address, err)
			}
			if keys := root.Keys(); len(keys) != 2 || !keys[0].First || keys[1].First || root.Test != tc.test {
				t.Errorf("the root file reads as %+v", keys)
			}
		}
	}
}

func TestOnlyAPersonStartsWithNoEarlierKey(t *testing.T) {
	for _, template := range []string{"", "cloud"} {
		if files, err := bundle.Starter(bundle.StarterOptions{Template: template, NoEarlierKey: true, Now: personalNow}); err == nil || files != nil {
			t.Errorf("%q: %v, %v", template, files, err)
		}
	}
}
