package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/wanted"
)

// The serial number of the card of a delegation is read from its file, and a file that is missing or refused is
// an error: never a card that is not compared.
func TestTheCardOfADelegationIsReadFromItsFile(t *testing.T) {
	const head = "version: 1\nkind: day-to-day\napplications: [openpgp]\n"
	for name, tc := range map[string]struct {
		file string // "" for no file
		want string // "" for an error
	}{
		"a serial with a leading zero": {head + "serial: \"012345678\"\n", "12345678"},
		"no file":                      {"", ""},
		"a file that is refused":       {head + "serial: \"12345678\"\nholder: nobody\n", ""},
		"no serial number":             {head, ""},
		"an empty serial number":       {head + "serial: \"\"\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.file != "" {
				if err := os.MkdirAll(filepath.Join(dir, wanted.CardsDir), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, wanted.CardsDir, "day-ben.yaml"), []byte(tc.file), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			fsys, err := fsx.OpenFS(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fsys.Close() }()
			serial, err := cardSerialOf(fsys, &wanted.Delegation{Card: "day-ben"})
			if serial != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("serial %q, error %v, want %q", serial, err, tc.want)
			}
		})
	}
}

// The member touch of the delegation goes into the configuration of the checks.
func TestTheTouchOfADelegationGoesToTheChecks(t *testing.T) {
	s, err := wanted.ParseSettings("ritueel.yaml", []byte("version: 1\nkind: personal\nperson: {name: Ben Example, address: ben@example.com}\n"+
		"policy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.4\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, touch := range []string{"", "on", "off", "cached"} {
		text := "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day-ben\n"
		if touch != "" {
			text += "touch: \"" + strings.TrimSpace(touch) + "\"\n"
		}
		d, err := wanted.ParseDelegation("daily", []byte(text), s)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := configOf(s, d, []handoff.RootRef{{}}, testClock, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Delegation.Touch; got != touch {
			t.Errorf("touch %q, want %q", got, touch)
		}
	}
}
