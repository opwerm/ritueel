package ceremony_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// That a key is for software is said by the member for_software of the plan, the record and both root.json, and by
// nothing else. The names have Software.

func TestTheFilesOfASoftwareKeySayThatItIsForSoftware(t *testing.T) {
	m, p, _ := sbBorn(t)
	if !p.MainKeyBirth.ForSoftware {
		t.Error("the plan does not say for_software")
	}
	if rec := m.record(p.Name); !rec.ForSoftware {
		t.Error("the record does not say for_software")
	}
	for _, label := range []string{"B", "C"} {
		r, err := files.ReadRootJSON(m.read("roots/" + label + "/root.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !r.ForSoftware {
			t.Errorf("the root.json of %s does not say for_software", label)
		}
	}
	if st := m.state(); !st.ForSoftware || !ceremony.SoftwareKey(st) {
		t.Errorf("the state: for software %t", st.ForSoftware)
	}
}

// A record and a root.json that disagree are refused, also when the record lists the changed file.
func TestCheckHistoryRefusesASoftwareKeyWhoseRecordAndRootFileDisagree(t *testing.T) {
	for _, label := range []string{"B", "C"} {
		t.Run(label, func(t *testing.T) {
			m, p, _ := sbBorn(t)
			path := "roots/" + label + "/root.json"
			before := m.read(path)
			r, err := files.ReadRootJSON(before)
			if err != nil {
				t.Fatal(err)
			}
			r.ForSoftware = false
			r.Version = r.LowestVersion()
			after, err := r.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			record := "history/" + p.Name + "/" + files.RecordFile
			changed := strings.Replace(string(m.read(record)), files.Digest(before), files.Digest(after), 1)
			for name, data := range map[string]string{path: string(after), record: changed} {
				if err := os.WriteFile(filepath.Join(m.dir(), filepath.FromSlash(name)), []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out := m.cli("", "check", "history")
			if out.code == 0 || !strings.Contains(out.stdout+out.stderr, "for software") {
				t.Errorf("check history: %d %s %s", out.code, out.stdout, out.stderr)
			}
		})
	}
}

// A person whose name has the shape of the name of a release key stays a person: the files do not say for_software.
func TestAPersonCalledLikeAReleaseKeyIsNotASoftwareKey(t *testing.T) {
	m := fbNew(t)
	settings := string(m.read("ritueel.yaml"))
	changed := strings.Replace(settings, "Quokka Tester", "Example Release Root A", 1)
	if changed == settings {
		t.Fatalf("the settings do not name the person:\n%s", settings)
	}
	m.write("ritueel.yaml", changed)
	m.write("want/roots/openpgp.yaml", strings.NewReplacer("label: B", "label: A", "label: C", "label: B").Replace(neRoot("")))
	m.fbAdopt(0)
	m.fbAdopt(1)
	m.now = m.now.Add(time.Hour)
	m.ride = m.fbInput
	p, done, err := m.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	if got := p.MainKeyBirth.Keys[0].UserIDs; len(got) != 1 || got[0] != "Example Release Root A <quokka@example.org>" {
		t.Fatalf("the user ID of the published key: %q", got)
	}
	if rec := m.record(p.Name); p.MainKeyBirth.ForSoftware || rec.ForSoftware {
		t.Error("the files of a person say for_software")
	}
	if st := m.state(); st.ForSoftware || ceremony.SoftwareKey(st) {
		t.Error("the person is taken for a software key")
	}
	if _, err := os.Stat(filepath.Join(m.dir(), filepath.FromSlash(done.TrustSet), "keyring.gpg")); !os.IsNotExist(err) {
		t.Errorf("the set of a person has a keyring file: %v", err)
	}
	out := m.cli("", "status")
	if strings.Contains(out.stdout+out.stderr, "signing key below the published key") {
		t.Errorf("status speaks of a software key:\n%s", out.stdout)
	}
}
