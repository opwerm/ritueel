package publish_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/publish"
)

func TestTheNameOfAServer(t *testing.T) {
	for _, tc := range [][2]string{
		{"keys.example.org", "keys.example.org"}, {"  https://Keys.Example.ORG/ ", "keys.example.org"}, {"hkps://a-b.example.org//", "a-b.example.org"},
	} {
		if got, err := publish.ServerName(tc[0]); err != nil || got != tc[1] {
			t.Errorf("%q: %q, %v", tc[0], got, err)
		}
	}
	for _, typed := range []string{
		"", "keys", "localhost", "10.0.0.1", "keys.example.org:80", "keys.example.org/x", "a@keys.example.org", "-a.example.org", "a-.example.org",
		"a..example.org", "keys.example.org.", "0x7f.1", "127.0.0x0.1", "192.168.1.0x1", "k\u00e9ys.example.org", "keys.example.org\x1b", "[::1]", "ftp://keys.example.org",
		strings.Repeat("a", 64) + ".org", strings.Repeat("a.", 130) + "org",
	} {
		if got, err := publish.ServerName(typed); !errors.Is(err, publish.ErrServerName) {
			t.Errorf("%q: %q, %v", typed, got, err)
		}
	}
}

func TestAUserNameOnGitHub(t *testing.T) {
	for _, n := range []string{"ada", "Ada-Example-1"} {
		if got, err := publish.GitHubName(n); err != nil || got != n {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", "-ada", "ada-", "a--b", "ada/x", "ada.gpg", "a b", "ad\u00e9", "../x", strings.Repeat("a", 40)} {
		if _, err := publish.GitHubName(n); !errors.Is(err, publish.ErrGitHubName) {
			t.Errorf("%q: %v", n, err)
		}
	}
}

func TestTheOwnListReplacesTheBuiltInOneAsAWhole(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "config", "ritueel")
	l, err := publish.LoadList(folder)
	if err != nil || l.Own || !slices.Equal(l.Servers, publish.BuiltIn()) {
		t.Fatalf("%+v, %v", l, err)
	}
	if _, err := os.Stat(folder); err == nil {
		t.Error("a look made the folder")
	}
	l, err = l.With("keys.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if err := publish.SaveList(folder, l); err != nil {
		t.Fatal(err)
	}
	if _, err := l.With("keys.example.org"); !errors.Is(err, publish.ErrOnList) {
		t.Errorf("%v", err)
	}
	for _, s := range []string{publish.OpenPGPOrg, publish.Ubuntu, "keys.example.org"} {
		if l, err = l.Without(s); err != nil {
			t.Fatal(err)
		}
		if err := publish.SaveList(folder, l); err != nil {
			t.Fatal(err)
		}
	}
	// an empty list stays empty: the built-in servers do not come back
	l, err = publish.LoadList(folder)
	if err != nil || !l.Own || len(l.Servers) != 0 {
		t.Errorf("%+v, %v", l, err)
	}
	if _, err := l.Without(publish.Ubuntu); !errors.Is(err, publish.ErrNotOnList) {
		t.Errorf("%v", err)
	}
	dir, _ := os.Stat(folder)
	file, _ := os.Stat(filepath.Join(folder, publish.ListFile))
	if dir.Mode().Perm() != 0o700 || file.Mode().Perm() != 0o600 {
		t.Errorf("the folder is %v and the file %v", dir.Mode(), file.Mode())
	}
	if all, _ := os.ReadDir(folder); len(all) != 1 {
		t.Errorf("files are left: %v", all)
	}
}

func TestAListHasAnEnd(t *testing.T) {
	l := publish.List{}
	for i := range publish.MaxServers {
		var err error
		if l, err = l.With(strings.Repeat("a", i+1) + ".example.org"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.With("keys.example.org"); !errors.Is(err, publish.ErrListFull) {
		t.Errorf("%v", err)
	}
}

func TestADamagedListIsNeverReplacedByTheBuiltInOne(t *testing.T) {
	good := `{"version": 1, "servers": ["keys.example.org"]}`
	write := func(t *testing.T, text string, mode os.FileMode) string {
		folder := filepath.Join(t.TempDir(), "ritueel")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(folder, publish.ListFile)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return folder
	}
	if l, err := publish.LoadList(write(t, good, 0o600)); err != nil || !slices.Equal(l.Servers, []string{"keys.example.org"}) {
		t.Fatalf("%+v, %v", l, err)
	}
	refused := func(t *testing.T, folder string) {
		t.Helper()
		if l, err := publish.LoadList(folder); !errors.Is(err, publish.ErrList) || l.Servers != nil {
			t.Errorf("%+v, %v", l, err)
		}
	}
	for name, text := range map[string]string{
		"empty": "", "no JSON": "x", "another version": `{"version": 2, "servers": []}`, "an unknown member": `{"version": 1, "servers": [], "x": 1}`,
		"no name": `{"version": 1, "servers": ["keys.example.org/x"]}`, "capital letters": `{"version": 1, "servers": ["Keys.example.org"]}`,
		"twice": `{"version": 1, "servers": ["keys.example.org", "keys.example.org"]}`, "too long": good + strings.Repeat(" ", 20000),
		"too many": `{"version": 1, "servers": ["a.b"` + strings.Repeat(`, "a.b"`, 40) + `]}`,
	} {
		t.Run(name, func(t *testing.T) { refused(t, write(t, text, 0o600)) })
	}
	t.Run("others can write the file", func(t *testing.T) { refused(t, write(t, good, 0o622)) })
	t.Run("others can write the folder", func(t *testing.T) {
		folder := write(t, good, 0o600)
		if err := os.Chmod(folder, 0o770); err != nil { //nolint:gosec // the fault that is tested
			t.Fatal(err)
		}
		refused(t, folder)
		if err := publish.SaveList(folder, publish.List{}); !errors.Is(err, publish.ErrList) {
			t.Errorf("%v", err)
		}
	})
	t.Run("a link", func(t *testing.T) {
		folder := write(t, good, 0o600)
		path := filepath.Join(folder, publish.ListFile)
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".old", path); err != nil {
			t.Fatal(err)
		}
		refused(t, folder)
	})
	t.Run("a folder in its place", func(t *testing.T) {
		folder := filepath.Join(t.TempDir(), "ritueel")
		if err := os.MkdirAll(filepath.Join(folder, publish.ListFile), 0o700); err != nil {
			t.Fatal(err)
		}
		refused(t, folder)
	})
	t.Run("no folder is named", func(t *testing.T) {
		refused(t, "")
		if err := publish.SaveList("", publish.List{}); !errors.Is(err, publish.ErrList) {
			t.Errorf("%v", err)
		}
	})
}
