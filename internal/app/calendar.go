package app

import (
	"context"
	"path/filepath"
	"slices"

	"ritueel.id/ritueel/internal/calendar"
	"ritueel.id/ritueel/internal/window"
)

// This file is the calendar file (record 0020, rule 16): the line of "Left to do" that stands after a goal that made or
// renewed keys, and its button, which saves the file into the folder for documents.

const (
	actSaveCalendar = "save-calendar"
	leftCalendar    = "calendar"
)

// calendarDates are the dates of all bundles of all owners. A folder that cannot be read is a fault of the program, and
// does not stop the others.
func (s *Sitting) calendarDates(ctx context.Context) ([]calendar.Date, error) {
	s.mu.Lock()
	keeper := s.ownKeeper() // practice keys have no dates that matter
	s.mu.Unlock()
	book, err := keeper.Read()
	if err != nil {
		return nil, err
	}
	var folders []string
	for _, o := range book.Owners {
		folders = append(folders, o.Bundles...)
	}
	dates, unread, err := calendar.Read(ctx, folders, s.cfg.Now())
	for _, u := range unread {
		s.cfg.Fault(&unreadFolder{u})
	}
	return dates, err
}

// unreadFolder is a fault. It holds a path, which only [Config.Fault] may hear.
type unreadFolder struct{ u calendar.Unread }

func (e *unreadFolder) Error() string {
	return "the calendar: " + e.u.Path + ": " + e.u.Why
}

// withCalendar is what is left with the line of the calendar file, which has the day of the next renewal. Without such a
// day there is no line.
func (s *Sitting) withCalendar(ctx context.Context, left List[Left]) List[Left] {
	dates, err := s.calendarDates(ctx)
	if err != nil {
		s.cfg.Fault(err)
		return left
	}
	i := -1
	for n, d := range dates {
		if d.Kind == calendar.Renewal && (i < 0 || d.At.Before(dates[i].At)) {
			i = n
		}
	}
	if i < 0 {
		return left
	}
	return append(withoutCalendar(left), Left{Kind: leftCalendar, Day: dayText(dates[i].At)})
}

func withoutCalendar(left List[Left]) List[Left] {
	return slices.DeleteFunc(slices.Clone(left), func(l Left) bool { return l.Kind == leftCalendar })
}

// saveCalendar is the act of the button. It is "not now" without its line. A file that could not be saved is said in the
// line.
func (s *Sitting) saveCalendar(ctx context.Context) error {
	s.mu.Lock()
	offered := slices.ContainsFunc(s.left, func(l Left) bool { return l.Kind == leftCalendar })
	s.mu.Unlock()
	if !offered {
		return window.ErrNotNow
	}
	if err := s.writeCalendar(ctx); err != nil {
		s.cfg.Fault(err)
		s.update(func() {
			s.left = slices.Clone(s.left)
			for i := range s.left {
				if s.left[i].Kind == leftCalendar {
					s.left[i].Failed = true
				}
			}
		})
		return nil
	}
	s.update(func() {
		just := Just{}
		if s.just != nil {
			just = *s.just
		}
		just.Calendar = true
		s.just, s.left = &just, withoutCalendar(s.left)
	})
	return nil
}

func (s *Sitting) writeCalendar(ctx context.Context) error {
	dates, err := s.calendarDates(ctx)
	if err != nil {
		return err
	}
	data, err := calendar.File(s.cfg.Now(), dates)
	if err != nil {
		return err
	}
	documents, err := s.cfg.Places.Documents()
	if err != nil {
		return err
	}
	return calendar.Save(filepath.Join(documents.Path, calendar.Name), data)
}
