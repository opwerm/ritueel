package app

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// The window draws the covers and the program names them: both lists hold the same names in the same order.
func TestTheWindowDrawsTheLooksThatTheProgramNames(t *testing.T) {
	code, err := os.ReadFile("../../ui/src/app/draw/covers.tsx")
	if err != nil {
		t.Fatal(err)
	}
	table := regexp.MustCompile(`(?s)export const LOOKS: Record<string, Look> = \{\n(.*?)\n\};`).FindSubmatch(code)
	if table == nil {
		t.Fatal("the table of the looks is not there")
	}
	var drawn []string
	for _, m := range regexp.MustCompile(`(?m)^  (?:'([^']+)'|(\w+)):`).FindAllSubmatch(table[1], -1) {
		drawn = append(drawn, string(m[1])+string(m[2]))
	}
	if !slices.Equal(drawn, Looks("")) {
		t.Errorf("the window draws %q, the program names %q", drawn, Looks(""))
	}
}
