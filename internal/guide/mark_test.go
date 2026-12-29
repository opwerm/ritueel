package guide_test

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

// The cases stand in a file that the page reads too, so the two functions cannot come apart.
func TestMark(t *testing.T) {
	data, err := os.ReadFile("testdata/mark.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name   string        `json:"name"`
			Steps  []guide.Step  `json:"steps"`
			Done   []string      `json:"done"`
			States []guide.State `json:"states"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("the file holds no case")
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got := []guide.State{}
			for _, s := range guide.Mark(c.Steps, c.Done) {
				got = append(got, s.State)
			}
			if !slices.Equal(got, c.States) {
				t.Errorf("the states are %q, want %q", got, c.States)
			}
			for _, s := range c.Steps {
				if s.State != "" {
					t.Errorf("Mark changed the step %s that it was given", s.ID)
				}
			}
		})
	}
}
