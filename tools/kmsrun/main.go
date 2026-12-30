// Command kmsrun is the one run of ritueel with test keys on the real AWS KMS. docs/contributing/kms-run.md says how it is
// started, what it makes, what it costs, and how a run that stopped is cleaned up. Nothing starts it by itself: no recipe, no
// workflow and no test.
//
// Usage: kmsrun -env FILE [-yes] [-every] plan|run|clean|list
//
// plan is a dry run: it asks nothing of the service. run and clean need -yes. The names of the account, the roles and the
// profiles stand in FILE, outside the repository, and are never printed.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/cloudkms"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := start(ctx, os.Args[1:], os.Stdout, func(r *runner) error {
		if r.set.awsConfig != "" {
			if err := os.Setenv("AWS_CONFIG_FILE", r.set.awsConfig); err != nil {
				return err
			}
		}
		r.connect, r.ritueel, r.now, r.pause = cloudkms.ConnectRealRun, realProgram(r.set), time.Now, wait
		return nil
	})
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "kmsrun:", err)
		os.Exit(1)
	}
}

const usage = "usage: kmsrun -env FILE [-yes] [-every] plan|run|clean|list"

// start reads the command line and does the word. wire gives the runner what reaches the service; plan does not call it.
func start(ctx context.Context, args []string, out io.Writer, wire func(*runner) error) error {
	flags := flag.NewFlagSet("kmsrun", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	env := flags.String("env", "", "")
	yes := flags.Bool("yes", false, "")
	every := flags.Bool("every", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 || *env == "" {
		return errors.New(usage)
	}
	word := flags.Arg(0)
	if !slices.Contains([]string{"plan", "run", "clean", "list"}, word) || (*every && word != "clean") {
		return errors.New(usage)
	}
	set, err := readSettings(*env)
	if err != nil {
		return err
	}
	r := &runner{set: set, out: out}
	if word == "plan" {
		dryRun(set, r.say)
		return nil
	}
	if (word == "run" || word == "clean") && !*yes {
		return errors.New(word + " changes the account: look at the dry run first (kmsrun -env FILE plan), and then give -yes")
	}
	if err := wire(r); err != nil {
		return err
	}
	switch word {
	case "run":
		err = r.run(ctx)
	case "clean":
		err = r.clean(ctx, *every)
	case "list":
		if err = r.load(); err == nil {
			if err = r.take(ctx); err == nil {
				err = r.list(ctx, nil)
			}
		}
	}
	if err != nil {
		return errors.New(set.mask(err.Error()))
	}
	return nil
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// realProgram runs the program file of ritueel, or its code in this process when the clock has to stand elsewhere.
func realProgram(set *settings) program {
	return func(ctx context.Context, at time.Time, args ...string) (answer, error) {
		var stdout, stderr bytes.Buffer
		if !at.IsZero() {
			code := cli.Run(ctx, args, cli.Env{Stdout: &stdout, Stderr: &stderr, Build: buildinfo.Read(), Now: func() time.Time { return at },
				// The keys of this run are in the service, so this process holds nothing that swap or a core file could show.
				Harden: func(func(error)) error { return nil }})
			return answer{int(code), stdout.String(), stderr.String()}, nil
		}
		cmd := exec.CommandContext(ctx, set.binary, args...)
		cmd.Stdout, cmd.Stderr, cmd.Env = &stdout, &stderr, childEnvironment(os.Environ(), set.profiles["ceremony"])
		// An interrupted ritueel notes the keys that it made and ends by itself, so it is not killed at once.
		cmd.Cancel, cmd.WaitDelay = func() error { return cmd.Process.Signal(os.Interrupt) }, time.Minute
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			err = nil
		}
		if err != nil {
			return answer{}, err
		}
		return answer{cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()}, nil
	}
}

// childEnvironment makes the ceremony role the caller of the commands that take no profile. Credentials in the environment
// would win over a profile, so they do not go along.
func childEnvironment(env []string, profile string) []string {
	out := slices.DeleteFunc(slices.Clone(env), func(line string) bool {
		name, _, _ := strings.Cut(line, "=")
		return slices.Contains([]string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
			"AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"}, name)
	})
	return append(out, "AWS_PROFILE="+profile)
}
