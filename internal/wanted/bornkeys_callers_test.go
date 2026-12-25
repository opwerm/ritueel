package wanted_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/testrepo"
)

// The switch of the keys born on root cards is for tests: no other Go file of the module names its setter.
func TestOnlyTestsNameTheSetterOfTheBornKeysSwitch(t *testing.T) {
	root := testrepo.Root(t)
	var naming []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != root && strings.HasPrefix(d.Name(), "."):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "SetCardBornKeys") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			naming = append(naming, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"internal/wanted/bornkeys.go"}; !slices.Equal(naming, want) {
		t.Errorf("the non-test files that name SetCardBornKeys are %v, want %v", naming, want)
	}
}
