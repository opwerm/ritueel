package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

// repo is the root of the repository, seen from the folder of this package.
const repo = "../.."

// onDisk is lists.json as the screens read it.
type onDisk struct {
	Goals    []guide.Goal
	Texts    []guide.StepText
	Groups   []guide.Group
	Requests []guide.Request
	Steps    []guide.Step
	Lines    []guide.ResultLine
	Plans    []plan
	Sets     map[string]int
	Refusals []refusal
	Refused  map[string]int
}

func read(t *testing.T) (onDisk, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo, listsFile))
	if err != nil {
		t.Fatal(err)
	}
	var f onDisk
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f, string(data)
}

func TestTheFileIsWhatTheGeneratorMakes(t *testing.T) {
	if err := run([]string{"--check", "--root", repo}, io.Discard); err != nil {
		t.Error(err)
	}
}

func TestCheckFindsADifference(t *testing.T) {
	root := t.TempDir()
	if err := run([]string{"--check", "--root", root}, io.Discard); err == nil {
		t.Error("a missing file passed the check")
	}
	if err := run([]string{"--root", root}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--check", "--root", root}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, listsFile), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--check", "--root", root}, io.Discard); err == nil {
		t.Error("a changed file passed the check")
	}
}

func TestEveryGoalAndPlaceHasSteps(t *testing.T) {
	f, data := read(t)
	if strings.Contains(data, "slot-") {
		t.Error("a name that stands for a slot is left in the file")
	}
	texts := map[guide.Kind]bool{}
	for _, x := range f.Texts {
		texts[x.Kind] = true
	}
	// the goals and places that have steps
	has := map[string]bool{}
	for key, i := range f.Sets {
		parts := strings.Split(key, "|")
		p := f.Plans[i]
		if len(p.Steps) == 0 || len(p.Ready) == 0 || len(p.Result) == 0 || p.Who == "" || p.Built != (p.Why == "") {
			t.Errorf("%s: the list is not whole: %+v", key, p)
		}
		for _, s := range p.Steps {
			if !texts[f.Steps[s].Kind] {
				t.Errorf("%s: the step %q has no words", key, f.Steps[s].Kind)
			}
		}
		for _, l := range p.Result {
			if f.Lines[l].Text == "" {
				t.Errorf("%s: an empty line of the result", key)
			}
		}
		has[parts[0]+"|"+parts[1]+"|"+parts[2]] = true
	}
	for _, g := range guide.Goals() {
		for _, way := range g.Keys {
			places := way.Places
			if !slices.ContainsFunc(g.Questions(way.Key), func(q guide.Question) bool { return q.ID == guide.AskPlace }) {
				places = []guide.Place{""}
			}
			for _, place := range places {
				// a certificate root in a cloud key service or in a file has no card that can be lost
				if g.ID == guide.GoalLostCard && way.Key == guide.KeyRoot && place != guide.PlaceCards {
					continue
				}
				if k := string(g.ID) + "|" + string(way.Key) + "|" + string(place); !has[k] {
					t.Errorf("%s has no list", k)
				}
			}
		}
	}
	for key, i := range f.Refused {
		if !strings.HasPrefix(key, string(guide.GoalLostCard)+"|") || f.Refusals[i].Question != guide.AskLost {
			t.Errorf("%s: no list, because %q", key, f.Refusals[i].Message)
		}
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{"--what"}, {"more"}} {
		if err := run(args, io.Discard); err == nil || err.Error() != usage {
			t.Errorf("%q: %v", args, err)
		}
	}
}
