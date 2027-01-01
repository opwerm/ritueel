//go:build linux

package goalterm

import "testing"

func TestWhatIsSaidOfARootName(t *testing.T) {
	t.Parallel()
	const hint = "ritueel adds the word Root itself. Leave it out of the name."
	for name, c := range map[string]struct{ called, hint string }{
		"Example":       {called: "Example Root A and Example Root B"},
		"Beetroot":      {called: "Beetroot Root A and Beetroot Root B"},
		"Example Root":  {called: "Example Root Root A and Example Root Root B", hint: hint},
		"example root ": {called: "example root Root A and example root Root B", hint: hint},
		"Root":          {called: "Root Root A and Root Root B", hint: hint},
	} {
		called, said := rootNameSaid(name, []string{"A", "B"}, false)
		if called != "Your certificates will be called: "+c.called || said != c.hint {
			t.Errorf("%q: %q, %q", name, called, said)
		}
	}
	if called, _ := rootNameSaid("Example", []string{"A"}, true); called != "Your certificate will be called: Example Root A (TEST ONLY)" {
		t.Errorf("one test key: %q", called)
	}
}
