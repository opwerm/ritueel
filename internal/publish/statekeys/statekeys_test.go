package statekeys_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/publish/statekeys"
)

// keysOf are the keys of the bundle with what becomes of each: sent, or withheld because it is a standby key that nobody named.
func keysOf(t *testing.T, b *severaltest.Bundle, label string) string {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	st, err := personalstate.Read(t.Context(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := statekeys.KeysOf(st.MainKeys, label)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range keys {
		word := k.Label + " sent"
		if !k.IsSent() {
			word = k.Label + " withheld"
		}
		if k.Standby {
			word += " standby"
		}
		out = append(out, word)
	}
	return strings.Join(out, ", ")
}

// A standby key is withheld until it takes over or is ended, or until the person names it (record 0008, rule 21).
func TestOnlyAStandbyKeyThatNobodyNamedIsWithheld(t *testing.T) {
	type bundle = *severaltest.Bundle
	first := func(b bundle) { b.FirstBirth(nil) }
	pair := func(b bundle) { b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B"}) }
	for name, tc := range map[string]struct {
		make  []func(bundle)
		label string
		want  string
	}{
		"an adopted key alone":    {[]func(bundle){bundle.Adopt}, "", "A sent"},
		"an adopted key and two":  {[]func(bundle){bundle.Adopt, bundle.Birth}, "", "A sent, B sent, C withheld standby"},
		"the standby, named":      {[]func(bundle){bundle.Adopt, bundle.Birth}, "C", "C sent standby"},
		"the published, named":    {[]func(bundle){bundle.Adopt, bundle.Birth}, "B", "B sent"},
		"a new pair":              {[]func(bundle){first, pair}, "", "B sent, C withheld standby, D sent, E withheld standby"},
		"the standby took over":   {[]func(bundle){first, func(b bundle) { b.RevokeKey("B", openpgp.Compromised) }}, "", "B sent, C sent"},
		"the standby is ended":    {[]func(bundle){first, func(b bundle) { b.RevokeKey("C", openpgp.Compromised) }}, "", "B sent, C sent"},
		"a later standby":         {[]func(bundle){first, func(b bundle) { b.RevokeKey("C", openpgp.Compromised) }, func(b bundle) { b.NewStandby(severaltest.Standby{Label: "D", By: "B"}) }}, "", "B sent, C sent, D withheld standby"},
		"the replaced key is out": {[]func(bundle){first, pair, func(b bundle) { b.RevokeKey("B", openpgp.Superseded) }}, "", "B sent, C withheld standby, D sent, E withheld standby"},
	} {
		t.Run(name, func(t *testing.T) {
			b := severaltest.New(t)
			for _, step := range tc.make {
				step(b)
			}
			if got := keysOf(t, b, tc.label); got != tc.want {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
}
