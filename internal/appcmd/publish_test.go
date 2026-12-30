package appcmd

import (
	"bytes"
	"context"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestMain also plays the publish process: the test binary, started as `keys publish --for-app`, says what it was given.
func TestMain(m *testing.M) {
	if slices.Equal(os.Args[1:], []string{"keys", "publish", "--for-app"}) {
		in, _ := io.ReadAll(os.Stdin)
		dir, _ := os.Getwd()
		_, _ = os.Stdout.WriteString(dir + "\n" + strings.Join(os.Environ(), " ") + "\n" + string(in))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestThePublishProcessGetsTheTaskAndTheWayToTheNetworkOnly(t *testing.T) {
	env := map[string]string{"HOME": "/home/quokka", "HTTPS_PROXY": "http://proxy.example.org", "GNUPGHOME": "/home/quokka/.gnupg"}
	get := func(name string) string { return env[name] }
	out, err := publishProcess(get)(context.Background(), []byte("the task"))
	if err != nil {
		t.Fatal(err)
	}
	want := "/\nHTTPS_PROXY=http://proxy.example.org\nthe task"
	if !bytes.Equal(out, []byte(want)) {
		t.Errorf("the process got %q", out)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := publishProcess(get)(ended, []byte("the task")); err == nil {
		t.Error("an ended context starts a process")
	}
}
