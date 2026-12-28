package wanted

import (
	"strings"
	"testing"
)

// software_recovery_pair is the label of a pair in software, and needs backup_recovery.
func TestSoftwareRecoveryPairIsALabelOfAPair(t *testing.T) {
	// the label of the test values of testdata/recovery-software
	const label = "626lhujid6ifnlktpt45fy5zuii2y52hy4h4c576ziqj47gmtana"
	text := func(more ...string) []byte {
		return []byte(`version: 1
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
` + strings.Join(more, "\n") + "\n")
	}
	s, err := ParseSettings(SettingsPath, text("backup_recovery: true", "software_recovery_pair: "+label))
	if err != nil || s.SoftwarePair() != label {
		t.Fatalf("%v", err)
	}
	if s, err = ParseSettings(SettingsPath, text("backup_recovery: true")); err != nil || s.SoftwarePair() != "" {
		t.Fatalf("%v", err)
	}
	for name, more := range map[string][]string{
		"without backup_recovery":       {"software_recovery_pair: " + label},
		"backup_recovery false":         {"backup_recovery: false", "software_recovery_pair: " + label},
		"short":                         {"backup_recovery: true", "software_recovery_pair: " + label[:51]},
		"upper case":                    {"backup_recovery: true", "software_recovery_pair: " + strings.ToUpper(label)},
		"a last character of no digest": {"backup_recovery: true", "software_recovery_pair: " + label[:51] + "b"},
		"empty":                         {"backup_recovery: true", `software_recovery_pair: ""`},
		"a list":                        {"backup_recovery: true", "software_recovery_pair: [" + label + "]"},
	} {
		if _, err := ParseSettings(SettingsPath, text(more...)); err == nil || !strings.Contains(err.Error(), "software_recovery_pair") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
