package cli

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/ceremony"
)

// appSpec is the word app (record 0018, rule 3): the app in a window of its own, until the window closes. It has no flag, and
// none that would let it use real root cards.
var appSpec = spec{name: "app", usage: "open ritueel in a window of its own (test keys only, not yet with real root cards)",
	secrets: opensSecrets, run: runApp}

func runApp(ctx context.Context, c *Call) (*Result, error) {
	switch {
	case len(c.Args) > 0:
		return nil, UsageError{Msg: "app takes no argument"}
	case c.Global.Dir != "":
		return nil, UsageError{Msg: "app takes no --dir yet: it shows the keys of your list of owners"}
	}
	// Protected first: the program may start again for it, and the line below is then said once, by the second start.
	ctx, err := c.protect(ctx)
	_, _ = fmt.Fprintln(c.Env.Stderr, appcmd.TestOnly)
	if err != nil {
		return nil, err
	}
	if c.Env.App == nil {
		return nil, errors.New("this program cannot open a window")
	}
	err = appcmd.Run(ctx, appcmd.Setup{
		Computer: c.Env.App, Home: c.Env.Home, Settings: c.Env.ConfigDir, Now: c.Env.Now, Terminal: c.Env.Stderr,
		Env: ceremony.Env{Now: c.Env.Now, Self: c.Env.Self}, Change: changeInputs(c), Online: c.Env.Network != nil,
	})
	if err != nil {
		return nil, err
	}
	return &Result{ExitCode: ExitOK}, nil
}
