package ceremony_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The folder of --revocation-dir holds the first copy of the revocation files and removal authorisations, which are
// kept for as long as the keys live. No text of the program and no document tells a person to delete that folder, or
// says that they delete it.
func TestNoTextTellsAPersonToDeleteTheRevocationFolder(t *testing.T) {
	bad := regexp.MustCompile(`(?i)\bdelete[sd]? (the|that|this|your) (revocation )?folder\b|` +
		`folder[^."':;]{0,80}\b(which you delete|you delete|is deleted|the person deletes)\b`)
	// the pattern finds the words that once stood in the program
	for _, old := range []string{
		"the folder of --revocation-dir, which you delete after the birth",
		"the folder is deleted after the birth",
		"delete the folder that this run wrote into after you copied it",
	} {
		if !bad.MatchString(old) {
			t.Errorf("the pattern does not find %q", old)
		}
	}
	// a text that is written as several literals is one text
	joined := regexp.MustCompile(`"\s*\+\s*"`)
	root := filepath.Join("..", "..")
	read := 0
	for _, dir := range []string{"cmd", "internal", "docs"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			program := strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
			if !program && !strings.HasSuffix(path, ".md") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			read++
			if found := bad.FindString(joined.ReplaceAllString(string(data), "")); found != "" {
				t.Errorf("%s: %q", path, found)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if read < 100 {
		t.Errorf("only %d files were read", read)
	}
}
