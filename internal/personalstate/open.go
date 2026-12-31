package personalstate

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// ReadWhileOpen is [ReadFromFacts] for a bundle with an attempt that no record and no closing record settles yet, as a
// program leaves it that ended in the middle of a ceremony. A birth of main keys writes its files under roots/ before its
// record, so the files that the plan of such an attempt says it writes there are left out. Every other file is held as
// [ReadFromFacts] holds it.
func ReadWhileOpen(fsys fsx.FS, in *history.Inspection, facts *Facts) (*State, error) {
	st := &State{}
	if in == nil {
		return st.result(st.read(fsys, in, facts))
	}
	for _, folder := range in.Unfinished {
		writes, err := openWrites(fsys, folder)
		if err != nil {
			return nil, fmt.Errorf("the plan of the ceremony that is not finished cannot be read: %w", err)
		}
		st.open = append(st.open, writes...)
	}
	return st.result(st.read(fsys, in, facts))
}

// openWrites are the files under roots/ that the attempt in the ceremony folder writes: those of the plan of a birth of
// main keys, when the plan is the one that the attempt names. A folder with no such plan writes none.
func openWrites(fsys fsx.FS, folder string) ([]string, error) {
	dir := path.Join("history", folder)
	data, err := fsx.ReadFile(fsys, dir+"/"+files.AttemptFile)
	if err != nil {
		return nil, err
	}
	attempt, err := files.ReadAttempt(data)
	if err != nil {
		return nil, err
	}
	data, err = fsx.ReadFile(fsys, dir+"/"+files.PlanFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if files.Digest(data) != attempt.PlanSHA256 {
		return nil, nil
	}
	plan, err := files.ReadPlan(data)
	if err != nil {
		return nil, err
	}
	if plan.MainKeyBirth == nil {
		return nil, nil
	}
	var out []string
	for _, p := range plan.MainKeyBirth.Writes {
		if strings.HasPrefix(p, "roots/") && path.Clean(p) == p {
			out = append(out, p)
		}
	}
	return out, nil
}

// openLabels are the labels of the folders of roots/ in which the files of [State.open] stand.
func (st *State) openLabels() []string {
	var out []string
	for _, p := range st.open {
		if label, _, ok := strings.Cut(strings.TrimPrefix(p, "roots/"), "/"); ok {
			out = append(out, label)
		}
	}
	return out
}
