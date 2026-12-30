//go:build !offline

package cli_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

// The publish process of the app: `ritueel keys publish --for-app` reads one task and writes one answer. It has no folder.
func TestPublishForAppDoesOneTask(t *testing.T) {
	p := pubNew(t)
	cert := p.b.Certificate("A")
	key, err := publish.NewKey("A", true, cert, cert)
	if err != nil {
		t.Fatal(err)
	}
	world := servertest.New(publish.Ubuntu)
	process := publish.Run(func(ctx context.Context, task []byte) ([]byte, error) {
		var stdout, stderr bytes.Buffer
		env := cli.Env{Stdin: bytes.NewReader(task), Stdout: &stdout, Stderr: &stderr, Network: world}
		if code := cli.Run(ctx, []string{"keys", "publish", "--for-app"}, env); code != cli.ExitOK {
			return nil, errors.New(stderr.String())
		}
		return stdout.Bytes(), nil
	})
	seen, _, err := process.Look(t.Context(), []string{publish.Ubuntu}, "", []*publish.Key{key})
	if err != nil || len(seen) != 1 || len(seen[0].Keys) != 1 || seen[0].Keys[0].State != publish.StateNotThere {
		t.Fatalf("the look: %+v %v", seen, err)
	}
	if len(world.Sent()) != 0 {
		t.Errorf("a look sent: %v", world.Sent())
	}
	// it takes no other flag and no folder
	var stderr bytes.Buffer
	env := cli.Env{Stdin: strings.NewReader("{}"), Stdout: &bytes.Buffer{}, Stderr: &stderr, Network: world}
	if code := cli.Run(t.Context(), []string{"--dir", p.b.Dir, "keys", "publish", "--for-app"}, env); code == cli.ExitOK {
		t.Error("a task with a folder was taken")
	}
}
