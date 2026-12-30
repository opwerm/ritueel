//go:build linux

package app

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/calendar"
	"ritueel.id/ritueel/internal/window"
)

func calendarLine(v View) *Left {
	if i := slices.IndexFunc(v.Left, func(l Left) bool { return l.Kind == leftCalendar }); i >= 0 {
		return &v.Left[i]
	}
	return nil
}

func TestTheCalendarFileAfterTheFirstKeys(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	if err := r.do(`{"do":"save-calendar"}`); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("before there are keys: %v", err)
	}
	v := r.walk(func(v View) bool { return finished(v) && calendarLine(v) != nil })
	if day := calendarLine(v).Day; day == "" || calendarLine(v).Failed {
		t.Errorf("the line: %+v", calendarLine(v))
	}
	documents, err := r.places.Documents()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(documents.Path, calendar.Name)

	// a file that ritueel did not write stays, and the line says that nothing was saved
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.do(`{"do":"save-calendar"}`); err != nil {
		t.Fatal(err)
	}
	_, v = r.view(0)
	if line := calendarLine(v); line == nil || !line.Failed || v.Just == nil || v.Just.Calendar {
		t.Errorf("after a file of another: %+v %+v", line, v.Just)
	}
	if data, _ := os.ReadFile(path); string(data) != "mine" {
		t.Error("the file of another was changed")
	}
	r.faults = nil

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := r.do(`{"do":"save-calendar"}`); err != nil {
		t.Fatal(err)
	}
	_, v = r.view(0)
	if calendarLine(v) != nil || v.Just == nil || !v.Just.Calendar || v.Just.Made != wayGPG {
		t.Errorf("after the save: %+v %+v", v.Left, v.Just)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\r\n ", "")
	for _, s := range []string{"UID:renewal-1@", "UID:end-1@"} {
		if !strings.Contains(text, s) {
			t.Errorf("no %q in the file:\n%s", s, data)
		}
	}
	for name, serial := range serials {
		if strings.Contains(text, name) || serial > 9999 && strings.Contains(text, asJSON(t, serial)) {
			t.Errorf("the file names the card %s", name)
		}
	}
}
