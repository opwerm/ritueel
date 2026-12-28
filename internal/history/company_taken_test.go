//go:build linux || darwin

package history_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// coTakenSettings is a ritueel.yaml that names the pair with the label, or none when the label is empty.
func coTakenSettings(label string) []byte {
	text := `version: 1
name: Example
release_address: release@example.org
policy:
  stores: [piv]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
root_keys:
  - {label: A, card: root-a}
  - {label: B, card: root-b}
backup_recovery: true
`
	if label != "" {
		text += "software_recovery_pair: " + label + "\n"
	}
	return []byte(text)
}

// A birth that took over a pair in software: ritueel.yaml of the ceremony names the label of the recorded public halves,
// and the plan writes no file of the pair.
func TestACompanyBirthThatTookOverAPairIsHeldToItsLabel(t *testing.T) {
	const other = "626lhujid6ifnlktpt45fy5zuii2y52hy4h4c576ziqj47gmtana"
	for name, c := range map[string]struct {
		takes    bool
		settings func(label string) []byte
		want     []string
	}{
		"taken over":                        {true, coTakenSettings, nil},
		"made, and ritueel.yaml names none": {false, func(string) []byte { return coTakenSettings("") }, nil},
		"the label of another pair": {true, func(string) []byte { return coTakenSettings(other) },
			[]string{"roots/A/recovery-software-pair.json is not the pair with the label that ritueel.yaml"}},
		"the member is gone": {true, func(string) []byte { return coTakenSettings("") },
			[]string{"its plan writes no file of the backup recovery pair in software"}},
		"the plan made a pair of its own": {false, coTakenSettings,
			[]string{"names a pair in software to take over, and the plan writes recovery-software.age"}},
	} {
		t.Run(name, func(t *testing.T) {
			b := coNew(t)
			b.Takes, b.Settings = c.takes, c.settings
			birth := b.Birth("A", "B")
			if !slices.ContainsFunc(birth.Record.Artifacts, func(a files.FileRef) bool { return a.Path == files.SoftwarePairPath("A") }) {
				t.Fatal("the record lists no public halves")
			}
			got := coReport(t, b)
			if len(c.want) == 0 && got != "" {
				t.Fatalf("findings:\n%s", got)
			}
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("no finding with %q:\n%s", want, got)
				}
			}
		})
	}
}

// A copy of ritueel.yaml that was changed after the record is not the wanted copy.
func TestACompanyBirthThatTookOverAPairKeepsItsCopyOfTheSettings(t *testing.T) {
	b := coNew(t)
	b.Takes, b.Settings = true, coTakenSettings
	birth := b.Birth("A", "B")
	coClean(t, b)
	path := filepath.Join(b.Dir, filepath.FromSlash(birth.Path("wanted/ritueel.yaml")))
	if err := os.WriteFile(path, coTakenSettings(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := coReport(t, b); !strings.Contains(got, "wanted/ritueel.yaml") {
		t.Errorf("findings:\n%s", got)
	}
}
