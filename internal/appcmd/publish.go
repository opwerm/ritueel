package appcmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"ritueel.id/ritueel/internal/publish"
)

// The publish process (record 0021, rule 1) is this program once more, as `ritueel keys publish --for-app`. It opens no card
// and no key file: it gets one task on its input, which holds public keys and the names of servers, and nothing else.

// maxAnswer is more than any answer of the publish process is.
const maxAnswer = 32 << 20

// passed are the variables of the person that the publish process gets: how this computer reaches the network. No other one
// goes there, so it gets no home folder.
var passed = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// publishProcess is how the program starts its publish process.
func publishProcess(getenv func(string) string) publish.Run {
	return func(ctx context.Context, task []byte) ([]byte, error) {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return runPublish(ctx, self, getenv, task)
	}
}

func runPublish(ctx context.Context, program string, getenv func(string) string, task []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, program, "keys", "publish", "--for-app")
	cmd.Dir = "/"
	cmd.Env = []string{}
	for _, name := range passed {
		if v := getenv(name); v != "" {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	out := &bounded{left: maxAnswer}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(task), out, io.Discard
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("appcmd: the publish process did not finish")
	}
	return out.data.Bytes(), nil
}

// bounded takes so many bytes and no more.
type bounded struct {
	data bytes.Buffer
	left int
}

func (b *bounded) Write(p []byte) (int, error) {
	if len(p) > b.left {
		return 0, errors.New("appcmd: the answer is too long")
	}
	b.left -= len(p)
	return b.data.Write(p)
}
