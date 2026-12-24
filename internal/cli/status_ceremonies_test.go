package cli

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// The lines of status for the subkeys of an adopted key and for its later ceremonies.

func TestTheLineOfASubkeyOfStatus(t *testing.T) {
	fp, made := strings.Repeat("a", 40), time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	for want, s := range map[string]personalstate.Subkey{
		": sign, made 2026-11-27T09:00:00Z, states no end":                                    {Capabilities: []string{"sign"}},
		": sign and authenticate, made 2026-11-27T09:00:00Z, ends 2027-12-27T09:00:00Z":       {Capabilities: []string{"sign", "authenticate"}, HasEnd: true, End: made.AddDate(0, 13, 0)},
		": encrypt, made 2026-11-27T09:00:00Z, states no end, revoked":                        {Capabilities: []string{"encrypt"}, Revoked: true},
		": its certificate says no use, made 2026-11-27T09:00:00Z, ends 2027-12-27T09:00:00Z": {HasEnd: true, End: made.AddDate(0, 13, 0)},
	} {
		s.Fingerprint, s.Created = fp, made
		if got := subkeyLine(s); got != fp+want {
			t.Errorf("%q, want %q", got, fp+want)
		}
	}
}

func TestStatusNamesTheCeremoniesOfAKeyFromTheSecondOn(t *testing.T) {
	text := func(n int) string {
		k := &status.Key{Label: "A", Fingerprint: strings.Repeat("a", 40)}
		for i := 1; i <= n; i++ {
			kind := personalstate.KindBinding
			if i == 1 {
				kind = personalstate.KindAdoption
			}
			k.Ceremonies = append(k.Ceremonies, personalstate.Set{Folder: fmt.Sprintf("c%d", i), Dir: fmt.Sprintf("trust/%d-aaaaaaaa", i), Kind: kind})
		}
		return statusText(&status.Result{Key: k})
	}
	if got := text(1); strings.Contains(got, "ceremony c1") {
		t.Errorf("one ceremony is the adoption, and it has a line:\n%s", got)
	}
	if got := text(2); !strings.Contains(got, "  ceremony c1: the adoption of the key, trust set trust/1-aaaaaaaa\n  ceremony c2: an addition of subkeys, trust set trust/2-aaaaaaaa, the one in use\n") {
		t.Errorf("two ceremonies:\n%s", got)
	}
	got := text(maxCeremonyLines + 3)
	if strings.Count(got, "  ceremony ") != maxCeremonyLines || !strings.Contains(got, "  3 older ceremonies\n  ceremony c4: ") ||
		strings.Count(got, ", the one in use") != 1 || !strings.Contains(got, fmt.Sprintf("trust/%d-aaaaaaaa, the one in use\n", maxCeremonyLines+3)) {
		t.Errorf("more ceremonies than lines:\n%s", got)
	}
}
