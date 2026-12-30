package wanted_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// The wanted files of a key for software: name and release_address, one OpenPGP root file with a published key and a standby that are born on root
// cards with the release address as their one user ID.

const sfSettings = `version: 1
name: Quokka Tools
release_address: releases@example.org
policy:
  stores: [piv]
  min_firmware: 5.7.4
  pin_policy: [once]
  require_name_constraints: true
  validity_months: 13
`

const sfRoot = "version: 1\nkind: openpgp\nkeys:\n" +
	"  - {label: B, role: published, card: root-a, replaces: none, user_ids: [releases@example.org]}\n" +
	"  - {label: C, role: standby, card: root-b, user_ids: [releases@example.org]}\n"

func sfCards(t *testing.T, kind string) []*wanted.Card {
	t.Helper()
	var out []*wanted.Card
	for name, serial := range map[string]string{"root-a": "101", "root-b": "202"} {
		c, err := wanted.ParseCard(name, []byte("version: 1\nserial: \""+serial+"\"\nkind: "+kind+"\napplications: [piv]\n"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func sfRead(t *testing.T, settings, root string) (*wanted.Settings, []*wanted.Root) {
	t.Helper()
	s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(settings))
	if err != nil {
		t.Fatal(err)
	}
	r, err := wanted.ParseRoot("openpgp", []byte(root))
	if err != nil {
		t.Fatal(err)
	}
	return s, []*wanted.Root{r}
}

func TestTheWantedFilesOfASoftwareKey(t *testing.T) {
	s, roots := sfRead(t, sfSettings, sfRoot)
	if wanted.SoftwareRoot(s, roots) != roots[0] {
		t.Fatal("not a software key")
	}
	if err := wanted.CheckSoftware(s, roots, sfCards(t, "root")); err != nil {
		t.Errorf("refused: %v", err)
	}
	test := strings.Replace(sfRoot, "kind: openpgp\n", "kind: openpgp\ntest: true\n", 1)
	s, roots = sfRead(t, sfSettings, test)
	if err := wanted.CheckSoftware(s, roots, sfCards(t, "rehearsal")); err != nil {
		t.Errorf("a test key is refused: %v", err)
	}

	_, policy, _ := strings.Cut(sfSettings, "policy:")
	personal := "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: releases@example.org\npolicy:" + policy
	s, roots = sfRead(t, personal, sfRoot)
	if wanted.SoftwareRoot(s, roots) != nil {
		t.Error("the key of a person is taken for a software key")
	}
	s, roots = sfRead(t, sfSettings, "version: 1\nkind: openpgp\ntest: true\n")
	if wanted.SoftwareRoot(s, roots) != nil {
		t.Error("a root file without keys is taken for a software key")
	}
}

func TestTheWantedFilesOfASoftwareKeyThatAreRefused(t *testing.T) {
	swap := func(s, old, repl string) string { return strings.Replace(s, old, repl, 1) }
	two := swap(sfRoot, "replaces: none, user_ids: [releases@example.org]", "replaces: none, user_ids: [releases@example.org, more@example.org]")
	other := swap(sfRoot, "card: root-b, user_ids: [releases@example.org]", "card: root-b, user_ids: [more@example.org]")
	alone, _, _ := strings.Cut(sfRoot, "  - {label: C")
	adopted := "version: 1\nkind: openpgp\nkeys:\n" +
		"  - {label: A, role: adopted, fingerprint: \"" + strings.Repeat("a1", 20) + "\", valid_until: \"2029-01-02\"}\n" +
		"  - {label: B, role: published, card: root-a, replaces: A, overlap_until: \"2028-01-02\", user_ids: [releases@example.org]}\n"
	cases := map[string]struct{ settings, root, cards, says string }{
		"the example":          {swap(swap(sfSettings, "Quokka Tools", "Example"), "releases@example.org", "release@example.org"), swap(swap(sfRoot, "releases@example.org", "release@example.org"), "releases@example.org", "release@example.org"), "root", "replace the example"},
		"two addresses":        {sfSettings, two, "root", "release_address"},
		"another address":      {sfSettings, other, "root", "release_address"},
		"no standby":           {sfSettings, alone, "root", "standby"},
		"an adopted key":       {sfSettings, adopted, "root", "adopted"},
		"an encryption key":    {sfSettings, swap(sfRoot, "keys:", "encryption: true\nkeys:"), "root", "encryption"},
		"a rehearsal card":     {sfSettings, sfRoot, "rehearsal", "root card"},
		"a real card for test": {sfSettings, swap(sfRoot, "kind: openpgp\n", "kind: openpgp\ntest: true\n"), "root", "rehearsal"},
		"no store piv":         {swap(sfSettings, "[piv]", "[software]"), sfRoot, "root", "piv"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s, roots := sfRead(t, c.settings, c.root)
			if err := wanted.CheckSoftware(s, roots, sfCards(t, c.cards)); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("want %q: %v", c.says, err)
			}
		})
	}
	s, roots := sfRead(t, sfSettings, sfRoot)
	if err := wanted.CheckSoftware(s, roots, nil); err == nil || !strings.Contains(err.Error(), "no card file") {
		t.Errorf("no card files: %v", err)
	}
	x509, err := wanted.ParseRoot("x509", []byte("version: 1\nkind: x509\ntest: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := wanted.CheckSoftware(s, append(roots, x509), sfCards(t, "root")); err == nil || !strings.Contains(err.Error(), "one root file") {
		t.Errorf("two root files: %v", err)
	}
}
