package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/calendar"
	"ritueel.id/ritueel/internal/jsonset"
)

// This file is ritueel files calendar (record 0020, rule 16, and record 0022, rule 5): one calendar file of the dates to
// act on of all owners. It opens no key and changes no bundle.

var calendarSpec = spec{
	name:    "calendar",
	usage:   "save one calendar file of the dates to act on, of all your keys",
	run:     runCalendar,
	secrets: opensNothing,
	flags: func() []ucli.Flag {
		return []ucli.Flag{&ucli.StringFlag{Name: "out", Usage: "write the calendar file to `FILE`", Value: calendar.Name}}
	},
}

// calendarFolders are the folders whose dates go into the file: that of --dir, or else every folder of the list, also
// when the person stands in one of them.
func calendarFolders(ctx context.Context, c *Call) ([]string, *looked, error) {
	l := &looked{now: c.Env.Now()}
	if dir := c.Global.Dir; dir != "" {
		b, err := lookAt(ctx, dir, l.now)
		if err != nil {
			return nil, nil, err
		}
		if b.err != nil {
			return nil, nil, b.err
		}
		return []string{dir}, l, nil
	}
	if c.Env.Home == "" {
		return nil, nil, UsageError{Msg: noHomeMessage}
	}
	if err := l.lookAtList(ctx, c.Env.Home, c.Env.ConfigDir); err != nil {
		return nil, nil, err
	}
	var folders []string
	for _, o := range l.owners {
		for _, b := range o.bundles {
			folders = append(folders, b.path)
		}
	}
	return folders, l, nil
}

func runCalendar(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: fmt.Sprintf("files calendar: unknown command %+q", c.Args[0])}
	}
	folders, l, err := calendarFolders(ctx, c)
	if err != nil {
		return nil, err
	}
	dates, unread, err := calendar.Read(ctx, folders, l.now)
	if err != nil {
		return nil, err
	}
	var said strings.Builder
	for _, u := range unread {
		fmt.Fprintf(&said, "%s: %s.\n", jsonset.EscapeExact(u.Path), strings.TrimSuffix(jsonset.Escape(u.Why), "."))
	}
	if len(dates) == 0 {
		return nil, fmt.Errorf("there is no date to put in a calendar, so no file was written. %s", strings.TrimSpace(said.String()))
	}
	data, err := calendar.File(l.now, dates)
	if err != nil {
		return nil, err
	}
	path := c.FlagString("out")
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if err := calendar.Save(path, data); errors.Is(err, calendar.ErrNotOurs) {
		return nil, fmt.Errorf("%s is there and ritueel did not write it, so it was not changed: name another file with --out FILE", path)
	} else if err != nil {
		return nil, fmt.Errorf("the calendar file was not saved: %w", err)
	}

	var b strings.Builder
	b.WriteString(l.listWords())
	count := fmt.Sprintf("%d dates", len(dates))
	if len(dates) == 1 {
		count = "1 date"
	}
	fmt.Fprintf(&b, "Saved %s to %s\n", count, jsonset.EscapeExact(path))
	b.WriteString("\nTo put them in your calendar, open your calendar program and import this file.\n" +
		"The file names no person, no card and no address.\n" +
		"Save it again after a renewal and import the new file into the same calendar. Its entries replace the old ones,\n" +
		"and are not added twice. Not every calendar program does this, so look after the first time. When the new file\n" +
		"has fewer dates, delete the old entries that are left over yourself.\n")
	if said.Len() > 0 {
		b.WriteString("\nNot all dates are in the file:\n" + said.String())
	}
	return &Result{ExitCode: ExitOK, Warnings: l.warnings(), Text: b.String()}, nil
}
