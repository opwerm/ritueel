//go:build !offline

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/publish"
)

// save is publish --save: the public key as text in a new file. It writes over nothing, and it writes nothing into the bundle,
// where a file that no record lists would be a fault.
func (p *publishing) save() (*Result, error) {
	k, err := p.activeKey()
	if err != nil {
		return nil, err
	}
	path := p.FlagString(flagSave)
	if err := p.newFile(path); err != nil {
		return nil, err
	}
	saved, err := writeNew(path, k.Armour)
	if err != nil {
		return nil, err
	}
	return &Result{ExitCode: ExitOK, Saved: saved, Text: fmt.Sprintf("Saved the public key %s in %s.\n", k.Label, jsonset.EscapeExact(path))}, nil
}

// saveFound writes the found keys that the person made into the file of --save. Only a ceremony puts them into the bundle.
func (p *publishing) saveFound(plan publish.Plan) (*CheckedFile, error) {
	data, err := publish.FoundBytes(plan.Add)
	if err != nil {
		return nil, fmt.Errorf("the found keys could not be written as public keys: %w", err)
	}
	return writeNew(p.FlagString(flagSave), data)
}

// errFileExists refuses a file of --save that is there.
var errFileExists = Refusal{Reasons: []string{ReasonFileExists}, Msg: "the file of --save is there already, and ritueel writes over nothing: name a new file"}

// newFile refuses a file of --save that lies in the bundle or is there already.
func (p *publishing) newFile(path string) error {
	inside, err := inFolder(path, p.dir)
	if err != nil {
		return fmt.Errorf("the folder of --save cannot be looked at: %w", err)
	}
	if inside {
		return Refusal{Reasons: []string{ReasonInBundle}, Msg: "the file of --save lies in the bundle folder, where only a ceremony writes: name another folder"}
	}
	if _, err := os.Lstat(path); err == nil {
		return errFileExists
	}
	return nil // any other fault shows when the file is written
}

// writeNew writes public keys into a new file and reads them back.
func writeNew(path string, data []byte) (*CheckedFile, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // a public key: others may read it
	if errors.Is(err, fs.ErrExist) {
		return nil, errFileExists
	}
	if err != nil {
		return nil, err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("the file of --save is not whole, delete it: %w", err)
	}
	back, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(back, data) {
		return nil, errors.New("the file of --save does not read back as it was written, delete it")
	}
	return &CheckedFile{Name: filepath.Base(path), SHA256: files.Digest(data)}, nil
}

// inFolder reports whether a file at path would lie in the folder or below it, with every link followed.
func inFolder(path, folder string) (bool, error) {
	at, err := realFolder(filepath.Dir(path))
	if err != nil {
		return false, err
	}
	top, err := realFolder(folder)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(top, at)
	if err != nil {
		return false, err
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

func realFolder(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// showServerList is publish --servers. It needs no bundle and asks no server.
func showServerList(c *Call) (*Result, error) {
	l, err := serverList(c)
	if err != nil {
		return nil, err
	}
	return listResult(l, ""), nil
}

func listResult(l publish.List, first string) *Result {
	var b strings.Builder
	b.WriteString(first)
	kind := "The built-in list of key servers:"
	if l.Own {
		kind = "Your own list of key servers:"
	}
	b.WriteString(kind + "\n")
	for _, s := range l.Servers {
		b.WriteString("  " + s + "\n")
	}
	if len(l.Servers) == 0 {
		b.WriteString("  No key server is on your list. Nothing is sent.\n")
	}
	servers := l.Servers
	if servers == nil {
		servers = []string{}
	}
	return &Result{ExitCode: ExitOK, Keyservers: &KeyserversRef{Own: l.Own, Servers: servers}, Text: b.String()}
}

// takeOffServer is publish --take-off. It needs no bundle and asks no server.
func takeOffServer(c *Call) (*Result, error) {
	server, err := publish.ServerName(c.FlagString(flagTakeOff))
	if err != nil {
		return nil, UsageError{Msg: "--take-off: " + err.Error()}
	}
	l, err := serverList(c)
	if err != nil {
		return nil, err
	}
	l, err = l.Without(server)
	if err != nil {
		return nil, UsageError{Msg: "--take-off: " + err.Error()}
	}
	if err := publish.SaveList(c.Env.ConfigDir, l); err != nil {
		return nil, listRefusal(err)
	}
	return listResult(l, server+" is off your list. Keys that were sent stay there: nobody can take them back. ritueel only stops sending and looking there.\n"), nil
}

// addServer is publish --add-server: a server goes on the list only after it answered (record 0021, rule 8).
func (p *publishing) addServer(ctx context.Context) (*Result, error) {
	k, err := p.activeKey()
	if err != nil {
		return nil, err
	}
	l, err := serverList(p.Call)
	if err != nil {
		return nil, err
	}
	l, err = l.With(p.add)
	if err != nil {
		return nil, UsageError{Msg: "--add-server: " + err.Error()}
	}
	probe, cause := publish.Ask(ctx, p.Env.Network, p.add, k)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	first := p.add + " answered, and is on your list now. Nothing was sent to it.\n"
	switch probe {
	case publish.ProbeSilent:
		return nil, Refusal{Reasons: []string{ReasonServerSilent}, Msg: fmt.Sprintf("ritueel got no answer from %s (%v). It is not added.", p.add, cause)}
	case publish.ProbeOther:
		return nil, Refusal{Reasons: []string{ReasonNoKeyServer}, Msg: p.add + " answered, but not as a key server. It is not added."}
	case publish.ProbeNotThere:
		first += "It said that it does not have your key. A server that is no key server can say the same, so look at the result of the first send.\n"
	}
	if err := publish.SaveList(p.Env.ConfigDir, l); err != nil {
		return nil, listRefusal(err)
	}
	return listResult(l, first), nil
}
